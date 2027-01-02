#!/usr/bin/env python3
"""Compare what the real gateway serves with what the console expects, for the tiers as the default
and as rows. For each person it asks /managed/settings and /user/bootstrap, and compares the answer
with `_effective` in validate_gateway_config.py.

Usage: uv run --no-project --with pyjwt --with pyyaml scripts/tiers-gatecheck.py [image]
The image is dev-gateway, which the dev stack builds, or any other with the same gateway program.

PyJWT signs the tokens and isn't a dependency of the console, so the part that needs the console's
own packages runs in .venv. Needs the dev stack's database (dev/docker-compose.yml) and the
internet, because the gateway reads its issuer's discovery document when it starts.
Prints one line for each person, and exits with 1 on a difference and 2 if a gateway didn't start
or stopped answering.
"""
import http.client
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE = "dev-gateway"
JWT_SECRET = "dev-jwt-secret-at-least-32-bytes-long-000"
ENV = {"GATEWAY_POSTGRES_URL": "postgresql://postgres:dev@postgres:5432/claude_gateway",
       "GATEWAY_JWT_SECRET": JWT_SECRET, "GATEWAY_OIDC_CLIENT_SECRET": "dev",
       "GATEWAY_UPSTREAM_KEY": "dev"}
START_SECONDS = 45
# What the gateway adds for Claude Desktop from other parts of the config. Any other key is a
# difference.
ADDED = {"expiresAt", "inferenceCredentialKind", "inferenceGatewayBaseUrl",
         "inferenceGatewayManagedClaudeCode", "inferenceModels", "inferenceProvider"}


def starts() -> dict[str, dict]:
    """For each start of a gateway its config, and who asks it what. Runs in .venv."""
    sys.path.insert(0, str(ROOT))
    import yaml

    from app.control_plane.model import attach_policy, render_checked, validate_document
    from app.control_plane.starter import starter_sections
    from app.control_plane.tiers import TIERS, apply_tier, row_settings
    from app.control_plane.validate_gateway_config import _effective

    gateway = yaml.safe_load((ROOT / "dev/gateway.dev.yaml").read_text())
    gateway["oidc"]["issuer"] = "https://accounts.google.com"
    grants = [{"group": name.lower(), "servers": ["crm"] if name == "Team" else [],
               "settings": row_settings(name)} for name in TIERS]
    grants += [{"group": "one-key", "servers": [], "settings": {
                   "claude": {"sandbox": {"autoAllowBashIfSandboxed": False}},
                   "desktop": {"userPluginUploadsEnabled": True}}},
               {"group": "own-mcp-list", "servers": [], "settings": {
                   "claude": {"allowedMcpServers": [{"serverName": "own"}]}}},
               {"group": "own-websites", "servers": [], "settings": {
                   "claude": {"sandbox": {"network": {"allowedDomains": ["example.net"]}}}}},
               {"group": "only-servers", "servers": ["crm"]},
               {"group": "same-as-default", "servers": [], "settings": {}}]
    people = {grant["group"]: [grant["group"]] for grant in grants}
    people |= {"no row": ["staff"], "two rows, the looser first": ["regulated", "personal"],
               "a row and none": ["staff", "company"]}

    def start(default: str, sign_in: dict, emails=("demo@example.com",), under="code",
              **mcp) -> dict:
        doc = attach_policy({"gateway": {**gateway, "oidc": {**gateway["oidc"], **sign_in}}},
                            **starter_sections(gateway))
        security = doc["policy"]["security"]
        security["permissions"]["ask"].append("Bash(git push *)")
        security["sandbox"] |= {"excludedCommands": ["docker *"],
                                "network": {"allowedDomains": ["example.com"]}}
        doc["policy"]["mcp"] |= mcp
        doc = apply_tier(doc, default)
        doc["policy"]["lanes"]["gateway"]["settings_under"] = under
        doc["mcp"] = {"grants": grants, "everyone": ["docs"], "catalog": {
            name: {"transport": "http", "url": f"https://{name}.example.com/mcp",
                   "toolPolicy": {"*": "ask"}} for name in ("docs", "crm")}}
        validate_document(doc)
        text = render_checked(doc)
        *rows, base = yaml.safe_load(text)["managed"]["policies"]
        asks = []
        for email in emails:
            for who, groups in people.items():
                own = next((p for p in rows if set(p["match"].get("groups", ())) & set(groups)
                            or p["match"].get("email_domain") == email.split("@")[1]), base)
                asks.append({"who": who if len(emails) == 1 else f"{who}, {email}",
                             "groups": groups, "email": email,
                             "expected": base if own is base else _effective(base, own)})
        return {"config": text, "asks": asks}

    by_group = {"allowed_groups": [*(grant["group"] for grant in grants), "staff"]}
    found = {f"{name} as the default": start(name, by_group) for name in TIERS}
    found["Company as the default, under cli"] = start("Company", by_group, under="cli")
    found["Company as the default, by email domain"] = start(
        "Company", {"allowed_email_domains": ["example.com", "example.org"]},
        emails=("demo@example.com", "demo@example.org"),
        allowedMcpServers=[{"serverName": "example"}])
    found |= {f"{name} as the default, with an MCP list": start(
        name, by_group, allowedMcpServers=[{"serverName": "example"}]) for name in TIERS}
    return found


def docker(*args: str) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True)
    return (done.stdout + done.stderr).strip()


def ask(port: str, path: str, person: dict) -> dict:
    import jwt
    now = int(time.time())
    token = jwt.encode({"sub": "demo", "email": person["email"], "groups": person["groups"],
                        "iss": "http://localhost:8091", "aud": "claude-gateway", "iat": now,
                        "exp": now + 600}, JWT_SECRET)
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}",
                                     headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:
            return json.load(answer)
    except urllib.error.HTTPError as e:
        return {"HTTP": e.code}


def different(expected: dict, served: dict, added: set[str]) -> list[str]:
    """The keys with another value. The gateway may add the ones in `added`."""
    return sorted(key for key in expected.keys() | (served.keys() - added)
                  if expected.get(key) != served.get(key))


def check(name: str, start: dict, image: str, place: int) -> tuple[int, list[str]]:
    container = f"tiers-gatecheck-{os.getpid()}-{place}"
    # Here and not in $TMPDIR, because some Docker VMs share only the home folder.
    config = ROOT / ".out" / f"{container}.yaml"
    try:
        config.write_text(start["config"])
        config.chmod(0o644)                     # the container runs as another user
        started = docker("run", "-d", "--name", container, "--network", "dev_default",
                         "-p", "127.0.0.1::8080", *(f"-e{k}={v}" for k, v in ENV.items()),
                         "-v", f"{config}:/etc/claude/c.yaml:ro",
                         "--entrypoint", "/usr/local/bin/claude", image,
                         "gateway", "--config", "/etc/claude/c.yaml")
        deadline = time.monotonic() + START_SECONDS
        while "listening" not in (log := docker("logs", container)):
            running = docker("inspect", "-f", "{{.State.Running}}", container) == "true"
            if not running or time.monotonic() > deadline:
                return 2, [f"NO START  {name}: {started}\n{log[-2000:]}"]
            time.sleep(0.5)
        port = docker("port", container, "8080").rpartition(":")[2]
        lines, code = [], 0
        for person in start["asks"]:
            try:
                settings = ask(port, "/managed/settings", person)
                bootstrap = ask(port, "/user/bootstrap", person)
            except (OSError, http.client.HTTPException) as e:
                log = docker("logs", container)
                return 2, [*lines, f"NO ANSWER {name}: {person['who']}: {e!r}\n{log[-2000:]}"]
            half = "code" if "code" in person["expected"] else "cli"
            sandbox = person["expected"][half].get("sandbox", {})
            websites = sandbox.get("network", {}).get("allowedDomains")
            desktop = {"coworkEgressAllowedHosts": websites} if websites else {}
            wrong = [f"{half}.{key}" for key in different(
                person["expected"][half], settings.get("settings", settings), set())]
            wrong += [f"desktop.{key}" for key in different(
                desktop | person["expected"]["desktop"], bootstrap, ADDED)]
            code = code or int(bool(wrong))
            lines.append(f"{'DIFFERENT' if wrong else 'same     '} {name}: {person['who']}"
                         + (f": {', '.join(wrong)}" if wrong else ""))
        return code, lines
    finally:
        docker("rm", "-f", container)
        config.unlink(missing_ok=True)


def main(argv: list[str]) -> int:
    if argv == ["--starts"]:
        print(json.dumps(starts()))
        return 0
    rendered = subprocess.run([ROOT / ".venv/bin/python", __file__, "--starts"], check=True,
                              stdout=subprocess.PIPE, text=True).stdout
    (ROOT / ".out").mkdir(exist_ok=True)
    image = argv[0] if argv else IMAGE
    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(lambda job: check(*job[1], image, job[0]),
                                enumerate(json.loads(rendered).items())))
    for _, lines in results:
        print("\n".join(lines))
    return max(code for code, _ in results)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
