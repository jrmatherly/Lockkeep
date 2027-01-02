#!/usr/bin/env python3
"""Go through the whole first setup of the local stack, with two mistakes on the way.

Usage (the stack must be running with an empty database):
    .venv/bin/python dev/check_setup.py [TIER]
TIER is the tier of settings to choose in the setup, Personal without it. Prints one line for each
step, and exits 0 only if every step passes. The mistakes are a wrong address of the sign-in
provider and a wrong admin group. At the end, it looks for the pasted keys in the database and in
the logs. It never prints a key.
"""
import argparse
import html
import re
import secrets
import subprocess
import time
from pathlib import Path

import httpx

from check_signin import CONSOLE, GATEWAY, begin, check, guarded, sign_in, wait_ready

COMPOSE = ["docker", "compose", "-f", str(Path(__file__).with_name("docker-compose.yml"))]
ISSUER = "http://localhost:5556/dex"
SETUP_CODE = "dev-setup-code-0000"                       # these two are in docker-compose.yml
CLIENT_SECRET = "dev-client-secret"
PROVIDER_KEY = f"example-key-{secrets.token_hex(16)}"    # nobody calls the provider
WAIT_SECONDS = 90
TIERS = ("Personal", "Team", "Company", "Regulated")


def shown(pattern: str, page: str) -> str:
    """The text of the first part of the page that matches."""
    found = re.search(pattern, page, re.S)
    return html.unescape(" ".join(re.sub("<[^>]*>", " ", found[1]).split())) if found else ""


def send(console: httpx.Client, title: str, path: str, after: str, /, **form: str) -> None:
    """Send a form as a browser does, and check which page follows."""
    begin(title)
    r = console.post(path, data=form, headers={"Origin": CONSOLE})
    page = r.headers.get("location", "").partition("?")[0]
    problem = shown(r'<div class="alert alert--error"[^>]*>(.*?)</div>', r.text)
    check(r.status_code == 303 and page == after, page or f"{r.status_code} {problem}")


def answer_sign_in(console: httpx.Client, issuer: str, **key: str) -> None:
    send(console, "answer Sign-in", "/setup/sign_in", "/setup/people", preset="other",
         issuer=issuer, client_id="example-client-id", groups_claim="",
         scopes="openid profile email offline_access groups", **key)


def answer_people(console: httpx.Client, group: str) -> None:
    send(console, "answer People", "/setup/people", "/setup/providers", admin_groups=group,
         allowed_groups="")


def publish(console: httpx.Client) -> dict:
    """Start the gateway with the answers. Gives what it said."""
    send(console, "start the gateway", "/setup/publish", "/setup/finish#gateway")
    begin("wait for the gateway")
    deadline = time.monotonic() + WAIT_SECONDS
    while time.monotonic() < deadline:
        said = console.get("/setup/status").raise_for_status().json()
        if said["state"] in ("active", "failed"):
            return said
        time.sleep(1)
    return check(False, f"no result after {WAIT_SECONDS} seconds")


def output(*command: str) -> str:
    done = subprocess.run([*COMPOSE, *command], capture_output=True, text=True, check=True)
    return done.stdout + done.stderr


def run(tier: str) -> None:
    wait_ready(f"{CONSOLE}/readyz")
    with httpx.Client(base_url=CONSOLE, timeout=20) as console:
        begin("open the console")
        r = console.get("/")
        check(r.headers.get("location") == "/setup",
              "it leads to the setup" if r.headers.get("location") == "/setup" else
              "the setup is finished. Start again with an empty database, see dev/README.md")
        send(console, "enter the setup code", "/setup/unlock", "/setup", code=SETUP_CODE)

        send(console, "answer Organization", "/setup/organization", "/setup/sign_in",
             display_name="Example", short_name="example", dns_prefix="com.example",
             support_contact="", gateway_url=GATEWAY, trusted_proxies="")
        answer_sign_in(console, f"{ISSUER}/wrong", paste_client_secret=CLIENT_SECRET)
        answer_people(console, "Authors")
        send(console, "answer Model providers", "/setup/providers", "/setup/providers",
             action="add", provider="anthropic", name="anthropic", auth="api_key",
             base_url="https://models.example.com", paste_api_key=PROVIDER_KEY)
        send(console, "answer Extras", "/setup/extras", "/setup/secrets", desktop="on",
             telemetry_url="", tier=tier)
        send(console, "answer Keys", "/setup/secrets", "/setup/finish")

        said = publish(console)
        begin("see why the wrong address failed")
        found = re.search("expected 200 OK, got: 404", said["failure"] or "")
        check(said["state"] == "failed" and found,
              f"{said['state']}, {found[0] if found else 'without a 404'}")

        answer_sign_in(console, ISSUER)                  # the key of the first time stays
        check((said := publish(console))["state"] == "active", said["state"])

        redirect = sign_in(console)
        begin("see why the wrong group is refused")
        r = console.get(redirect)
        groups = shown(r'<dl class="setup-summary" id="your-groups">(.*?)</dl>', r.text)
        check(r.status_code == 422 and groups == "Groups in your sign-in authors "
              "Groups that may change settings Authors", groups or r.status_code)

        answer_people(console, "authors")
        check((said := publish(console))["state"] == "active", said["state"])
        redirect = sign_in(console)
        begin("finish the setup")
        r = console.get(redirect)
        page = r.headers.get("location", "").partition("?")[0]
        check(page == "/models", page or r.status_code)
        begin("open the setup again")
        check((r := console.get("/setup")).status_code == 404, r.status_code)

    begin("read the database and the logs")
    # Each has a text that must be there, or an empty output would pass.
    places = {
        "the database": (output("exec", "-T", "postgres", "pg_dump", "-U", "postgres",
                                "claude_gateway"), "setup_complete"),
        "the console's log": (output("logs", "console"), "Uvicorn running"),
        "the gateway's log": (output("logs", "gateway"), "supervisor: canarying"),
    }
    keys = {"provider's key": PROVIDER_KEY, "client secret": CLIENT_SECRET,
            "setup code": SETUP_CODE}
    problems = [f"{place} is incomplete" for place, (text, known) in places.items()
                if known not in text]
    problems += [f"the {name} is in {place}" for place, (text, _) in places.items()
                 for name, key in keys.items() if key in text]
    check(not problems, "; ".join(problems) or "no pasted key and no setup code in them")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("tier", nargs="?", choices=TIERS, default="Personal")
    guarded(run, ap.parse_args().tier)
