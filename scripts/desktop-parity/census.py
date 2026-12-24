"""Staged boot census: what does a gateway image do with each vendor 3P Desktop key the console
does not permit? Keys Desktop takes from MDM only are skipped: a bootstrap cannot set them.

Usage (repo root, dev compose postgres up):
  PYTHONPATH=. SESSION_SECRET_KEY=x ADMIN_GROUP=y .venv/bin/python \
    scripts/desktop-parity/census.py IMG REGISTRY_TSV [--out DIR] > census.tsv
Reads schema-snippets.json beside REGISTRY_TSV. Boots the fixture desktop block + every candidate
key, drops the keys the boot refuses and boots again until the rest LISTENS.
Output: key, verdict, reason. Boot logs go to DIR.
"""
import argparse
import datetime
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

from app.control_plane.fleet import (GATEWAY_DESKTOP_REFUSED, PERMITTED_POLICY_KEYS,
                                     project_desktop)

DEV_CONFIG = "dev/gateway.dev.yaml"
JWT_SECRET = "dev-jwt-secret-at-least-32-bytes-long-000"
ENV = {"GATEWAY_POSTGRES_URL": "postgresql://postgres:dev@postgres:5432/claude_gateway",
       "GATEWAY_JWT_SECRET": JWT_SECRET,
       "GATEWAY_OIDC_CLIENT_SECRET": "dev", "GATEWAY_UPSTREAM_KEY": "dev"}


def default_out() -> str:
    return f".out/desktop-parity-{datetime.date.today()}"


def base_desktop() -> dict:
    return project_desktop(json.loads(Path("tests/fixtures/fleet/policy.json").read_text()))


def guess(snippet: str):
    """A plausible value from the registry's minified schema. A wrong guess surfaces as a value
    refusal, which still proves the gateway KNOWS the key."""
    enum = re.search(r'O\(\["([^"]+)"', snippet)
    if enum:
        return enum.group(1)
    if ".int()" in snippet or "lc()" in snippet:
        lo = re.search(r"\.gte\((\d+)\)", snippet)
        return int(lo.group(1)) if lo else 1
    if re.match(r"F\(\w\(\)\.optional\(\),", snippet):
        return False
    return None


def boot(img: str, desktop: dict, name: str, while_up=None):
    """Boot the dev config with this desktop block. Returns (log, while_up() if it listened)."""
    doc = yaml.safe_load(Path(DEV_CONFIG).read_text())
    doc["managed"]["policies"][0]["desktop"] = desktop
    # In this container localhost:5556 isn't the stack's Dex. The issuer isn't what this tests.
    doc["oidc"]["issuer"] = "https://accounts.google.com"
    env = [x for k, v in ENV.items() for x in ("-e", f"{k}={v}")]
    with tempfile.TemporaryDirectory(dir=Path.cwd() / ".out") as tmp:
        cfg = Path(tmp) / "c.yaml"
        cfg.write_text(yaml.safe_dump(doc, sort_keys=False))
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        run = subprocess.run(
            ["docker", "run", "-d", "--platform", "linux/amd64", "--name", name,
             "--network", "dev_default", "-p", "127.0.0.1:18093:8080", *env,
             "-v", f"{cfg}:/etc/claude/c.yaml:ro", "--entrypoint", "/usr/local/bin/claude",
             img, "gateway", "--config", "/etc/claude/c.yaml"],
            capture_output=True, text=True)
        if run.returncode:
            sys.exit(f"docker run failed, nothing was tested: {run.stderr.strip()}")
        try:
            log = ""
            for _ in range(120):
                state = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", name],
                                       capture_output=True, text=True).stdout.strip()
                got = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
                log = got.stdout + got.stderr
                if "listening" in log or state != "true":
                    break
                time.sleep(0.5)
            else:
                sys.exit(f"the gateway neither listened nor exited in 60 s; no verdict:\n{log}")
            return log, while_up() if while_up and "listening" in log else None
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("img")
    ap.add_argument("registry", type=Path)
    ap.add_argument("--out", type=Path, default=Path(default_out()))
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    snippets = json.loads((args.registry.parent / "schema-snippets.json").read_text())
    known = PERMITTED_POLICY_KEYS | set(GATEWAY_DESKTOP_REFUSED) | {"claudeInChromeEnabled"}
    reg = [ln.split("\t") for ln in args.registry.read_text().splitlines()]
    cand = {r[0]: guess(snippets.get(r[0], "")) for r in reg
            if "3p" in r[1] and r[5] != "remote-disabled" and r[0] not in known}
    if not cand:
        sys.exit("no candidate keys: the registry is empty or the wrong file, so nothing was "
                 "tested")
    print(f"{len(reg)} registry keys, {len(cand)} candidates", file=sys.stderr)
    renames = {r[0]: r[6] for r in reg if r[6] and r[0] in PERMITTED_POLICY_KEYS}
    print(f"pending renames of permitted keys (watch the vendor changelog): {renames}",
          file=sys.stderr)
    result, notes = {}, {}
    for rnd in range(30):
        left = {k: v for k, v in cand.items() if k not in result}
        log, _ = boot(args.img, {**base_desktop(), **left}, "parity-census")
        (args.out / f"census-boot-r{rnd}.log").write_text(log)
        hit = False
        for ln in log.splitlines():
            m = (re.search(r'Bootstrap intake dropped "(\w+)": (.*)', ln)
                 or re.search(r"(?:desktop: |^\s+)([A-Za-z][A-Za-z0-9]*):? (.*)", ln))
            if not m or m.group(1) not in left or m.group(1) in result:
                continue
            key, why = m.group(1), m.group(2).strip()[:300]
            if " warn " in ln:
                notes.setdefault(key, why)
                continue
            empty = why.startswith("explicitly empty")
            result[key] = ("KNOWN-NEEDS-VALUE" if empty else "REFUSED", why)
            hit = True
        if "listening" in log:
            for k in left:
                if k not in result:
                    note = notes.get(k, "")
                    result[k] = ("PASSTHROUGH" if "as written" in note
                                 else "WARNED" if note else "ACCEPTED", note)
            break
        if not hit:
            sys.exit(f"round {rnd}: refused but no candidate named; see census-boot-r{rnd}.log")
    else:
        sys.exit("still refusing keys after 30 boots; no census written")
    for k in sorted(cand):
        print("\t".join((k, *result[k])))


if __name__ == "__main__":
    main()
