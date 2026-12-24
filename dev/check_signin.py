#!/usr/bin/env python3
"""Sign in to the local stack's console for real, then open three pages with that session.

Usage (the stack must be running): .venv/bin/python dev/check_signin.py [--browser] [--model ID]...
Prints one line for each step, and exits 0 only if every step passes. Without --browser it
approves the sign-in by itself, which works only with a provider that asks for nothing, like Dex.
Each --model sends one short request to a model, which costs money with a real provider.
"""
import argparse
import base64
import html
import json
import re
import sys
import time
from urllib.parse import parse_qs, urlsplit

import httpx

CONSOLE = "http://localhost:8090"
GATEWAY = "http://localhost:8091"
PAGES = ("/config", "/models", "/spend/limits")
WAIT_SECONDS = 300   # for a person, with --browser

step = "read the arguments"   # what a failure names


def begin(name: str) -> None:
    global step
    step = name


def check(ok: bool, result: object) -> None:
    if not ok:
        sys.exit(f"FAILED {step}: {result}")
    print(f"{step}: {result}", flush=True)


def wait_ready(url: str) -> None:
    begin(f"wait for {url}")
    for _ in range(60):
        try:
            if httpx.get(url, timeout=5).status_code == 200:
                return check(True, "ready")
        except httpx.TransportError:
            pass   # not listening yet
        time.sleep(1)
    check(False, "not ready after a minute")


def approve(link: str) -> None:
    """Do what a person does in the browser: open the link and confirm the code."""
    url = urlsplit(link)
    code = parse_qs(url.query)["user_code"][0]
    with httpx.Client(follow_redirects=True, timeout=20) as browser:
        browser.get(link).raise_for_status()
        # The gateway refuses a form that another site sent.
        r = browser.post(f"{url.scheme}://{url.netloc}{url.path}", data={"user_code": code},
                         headers={"Origin": GATEWAY, "Sec-Fetch-Site": "same-origin"})
    # A provider that asks for a password also answers 200, on its own page.
    if not str(r.url).startswith(f"{GATEWAY}/"):
        check(False, "the provider asks for something, use --browser")
    check(r.status_code == 200, r.status_code)


def poll(console: httpx.Client, device_code: str) -> dict:
    deadline, interval = time.monotonic() + WAIT_SECONDS, 5
    while True:
        answer = console.post("/signin/poll", json={"device_code": device_code}).json()
        if answer["status"] != "pending" or time.monotonic() > deadline:
            return answer
        if answer.get("slow_down"):
            interval += 5
        time.sleep(interval)


def sign_in(console: httpx.Client, browser: bool = False) -> str:
    """Sign in with this console session. Gives the page that the console leads to."""
    begin("start the sign-in")
    r = console.post("/signin/start")
    link = re.search(r'href="([^"]*/device\?[^"]*)"', r.text)
    code = re.search(r'const deviceCode = (".*?");', r.text)
    check(r.status_code == 200 and link and code,
          r.status_code if link and code else f"{r.status_code}, no device code")

    begin("approve the code")
    address = html.unescape(link[1])
    if browser:
        print(f"Open this link and sign in: {address}", flush=True)
    else:
        approve(address)

    begin("wait for the sign-in")
    answer = poll(console, json.loads(code[1]))
    check(answer["status"] == "complete", answer["status"])
    return answer["redirect"]


def run(browser: bool, models: list[str]) -> None:
    wait_ready(f"{CONSOLE}/healthz")
    wait_ready(f"{GATEWAY}/readyz")
    with httpx.Client(base_url=CONSOLE, timeout=20) as console:
        redirect = sign_in(console, browser)
        begin("land on the console")
        check(redirect == "/spend/dashboard", redirect)

        for page in PAGES:
            begin(f"GET {page}")
            r = console.get(page)
            banner = "alert--error" in r.text
            check(r.status_code == 200 and not banner,
                  f"{r.status_code}{', with an error on the page' if banner else ''}")

        for model in models:
            begin(f"ask {model}")
            session = json.loads(base64.b64decode(console.cookies["session"].split(".")[0]))
            r = httpx.post(f"{GATEWAY}/v1/messages", timeout=120,
                           headers={"Authorization": f"Bearer {session['gateway_token']}",
                                    "anthropic-version": "2023-06-01"},
                           json={"model": model, "max_tokens": 16,
                                 "messages": [{"role": "user", "content": "Say hello."}]})
            check(r.status_code == 200, r.status_code)
            text = "".join(block.get("text", "") for block in r.json()["content"])
            print(f"  reply: {text[:80]!r}")


def guarded(steps, *args) -> None:
    try:
        steps(*args)
    except Exception as e:
        # Only the type: the message can hold the link, the device code or the token.
        status = f" {e.response.status_code}" if isinstance(e, httpx.HTTPStatusError) else ""
        sys.exit(f"FAILED {step}: {type(e).__name__}{status}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--browser", action="store_true", help="a person approves the sign-in")
    ap.add_argument("--model", action="append", default=[], metavar="ID")
    args = ap.parse_args()
    guarded(run, args.browser, args.model)


if __name__ == "__main__":
    main()
