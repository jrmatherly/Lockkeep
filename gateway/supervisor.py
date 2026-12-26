#!/usr/bin/env python3
"""PID 1 for the gateway-supervisor pod.

Runs the closed `claude gateway` binary as a child and owns its config file:
  boot  -> fetch the ACTIVE version from the control plane -> write it under
           /tmp -> spawn -> wait for /readyz. Not ready: canary a waiting
           CANDIDATE, and exit when that isn't in use either. Console UNREACHABLE: boot from the
           last-good file (written only after a config became ready). Console
           ANSWERS no-active/401/403: the last-good file, then the mounted
           fallback file, then canary the first CANDIDATE. With none of these,
           retry with backoff, forever.
  tick  -> restart a dead child; if a CANDIDATE is offered to this pod, canary
           it (apply unless its text runs already, wait ready, report ok/failed WITH
           the binary's last stderr lines, restore on failure); else if the active
           sha changed, apply it after a jitter

Pull, never push. stdlib only: no pip in the gateway image. Under
readOnlyRootFilesystem the only writable path is /tmp.

Known limit: rolling apply is safe at 2 replicas because the canary pod already
runs a promoted config, so exactly one other pod restarts. Past 2 replicas two
pods can restart inside the same jitter window. Running more than two would need
a lease in the database (claim before apply, release after ready).
"""

from __future__ import annotations

import collections
import http.client
import json
import os
import random
import signal
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


# How long a gateway that runs the candidate's text already may take to show that it is ready.
STILL_READY_SECONDS = 3


class Unreachable(Exception):
    """The control plane did not answer: connection error, timeout, or a 5xx (its own 503
    while its store is down). Every other status is an ANSWER we must respect -- 404 "no
    active version", 401/403 (misconfiguration, logged loudly), any other 4xx (logged) --
    and means "nothing to apply from the console": last-good, then the mounted fallback,
    then the first candidate."""


class Tail:
    """Echo a child's stderr to ours (kubectl logs keep working) and keep the
    last lines so a failed canary can report the binary's own boot error."""

    def __init__(self, stream, keep: int = 40):
        self.lines: collections.deque = collections.deque(maxlen=keep)
        self._thread = threading.Thread(target=self._pump, args=(stream,), daemon=True)
        self._thread.start()

    def _pump(self, stream) -> None:
        for raw in iter(stream.readline, b""):
            line = raw.decode("utf-8", "replace")
            sys.stderr.write(line)
            self.lines.append(line.rstrip("\n"))

    def text(self) -> str:
        # The ready probe returns the instant the child exits; give the pump a bounded
        # moment to drain the last stderr lines (EOF arrives as the child's pipe closes).
        self._thread.join(timeout=1)
        out = "\n".join(self.lines)
        if self._thread.is_alive():   # child still alive, or a grandchild holds the pipe
            out += "\n[stderr still open: tail may be missing the binary's last lines]"
        return out


class Supervisor:
    def __init__(
        self,
        fetch,
        post,
        spawn,
        ready,
        pod: str,
        config_path: Path,
        fallback_path: Path | None = None,
        poll_seconds: int = 30,
        jitter_seconds: int = 20,
        log=print,
        last_good_path: Path | None = None,
        boot_retry_max_seconds: int = 30,
        stop_seconds: int = 30,
    ):
        self.fetch = fetch
        self.post = post
        self.spawn = spawn
        self.ready = ready
        self.pod = pod
        self.config_path = Path(config_path)
        self.fallback_path = Path(fallback_path) if fallback_path else None
        self.last_good_path = Path(last_good_path) if last_good_path else None
        if self.last_good_path is not None and self.last_good_path == self.config_path:
            raise ValueError("LAST_GOOD_PATH must differ from GATEWAY_CONFIG_PATH: the applied "
                             "file is last-WRITTEN, the last-good file is last-READY")
        self.boot_retry_max_seconds = boot_retry_max_seconds
        self.stop_seconds = stop_seconds
        self.poll_seconds = poll_seconds
        self.jitter_seconds = jitter_seconds
        self.log = log
        self.child = None
        self._signalled = None      # the last child that got SIGTERM
        self.current_text: str | None = None
        self.current_sha: str | None = None
        self.current_id: int | None = None
        self.last_error = ""
        # Canary verdict per candidate id, kept until the control plane accepts
        # the report: a re-offered candidate is re-reported, not re-applied. A good one counts
        # only while the version runs.
        self._verdicts: dict[int, tuple[bool, str | None]] = {}
        # The running config is a candidate that the console hasn't accepted, and there was
        # nothing before it. If the console withdraws it, no active version replaces it.
        self._unaccepted_first = False

    # ---- lifecycle ----

    def _active_path(self) -> str:
        return ("/internal/config/active?pod=" + urllib.parse.quote(self.pod)
                + f"&current_sha={self.current_sha or ''}&current_id={self.current_id or ''}")

    def boot(self) -> None:
        """Retry until something can be applied. A waiting pod is not-ready (the binary
        is not running), never dead."""
        delay = 5
        while True:
            try:
                active = self.fetch(self._active_path())
            except Unreachable as e:
                if self._boot_file(self.last_good_path, "last-good",
                                   f"control plane unreachable ({e})"):
                    return
                if self.last_good_path and self.last_good_path.exists():
                    self.log("supervisor: last-good did not become ready; retrying the console")
                else:
                    self.log(f"supervisor: control plane unreachable ({e}); retrying in {delay}s")
            else:
                if active:
                    self.log(f"supervisor: booting with active v{active['id']} "
                             f"({active['sha256'][:12]})")
                    if self._apply(active["yaml"], active["sha256"]):
                        self.current_id = active["id"]
                        return
                    why = self.last_error
                    self._drop_child()   # one that hangs could still become ready
                    # The correction may wait already, and no other replica may be there to try it.
                    try:
                        candidate = self.fetch(f"/internal/config/candidate?pod={self.pod}")
                    except Unreachable:
                        candidate = None
                    if candidate:
                        self._canary(candidate)
                        if self.current_id is not None:
                            return
                    # A published version passed a canary elsewhere; not ready HERE is an
                    # env mismatch worth a crashloop -- say why, the tail was echoed live.
                    raise SystemExit("supervisor: active config did not become ready on "
                                     f"boot: {why}")
                # The console answered without a config (no active / 401 / 403 / other 4xx):
                # what THIS pod last served ready beats the older mounted file.
                if self._boot_file(self.last_good_path, "last-good", "no active version"):
                    return
                if self.fallback_path and self.fallback_path.exists():
                    if self._boot_file(self.fallback_path, "fallback", "no active version"):
                        return
                    raise SystemExit("supervisor: fallback config did not become ready on "
                                     f"boot: {self.last_error}")
                why = ("no active version and no fallback (store empty? see "
                       'gateway/README.md "Recovery")')
                try:
                    candidate = self.fetch(f"/internal/config/candidate?pod={self.pod}")
                    if candidate:
                        if candidate["id"] not in self._verdicts:
                            delay = 2   # somebody is probably correcting the first version now
                        self._canary(candidate)
                        if self.current_id is not None:
                            return
                        why = f"v{candidate['id']} is not in use, and there is no other config"
                except Unreachable as e:
                    why = f"control plane unreachable ({e})"
                self.log(f"supervisor: {why}; retrying in {delay}s")
            time.sleep(delay)
            delay = min(delay * 2, self.boot_retry_max_seconds)

    def _boot_file(self, path: Path | None, label: str, why: str) -> bool:
        """Apply a file-sourced config (sha None: the first reachable active version always
        replaces it). False = absent or did not become ready; the caller decides what that
        means (a stale last-good is never fatal, a broken fallback is)."""
        if path is None or not path.exists():
            return False
        shown = f"last-good {path}" if label == "last-good" else str(path)
        self.log(f"supervisor: {why}; booting from {shown}")
        if not self._apply(path.read_text(), None):
            return False
        self.current_id = None
        return True

    def tick(self) -> None:
        if self.child is not None and self.child.poll() is not None:
            self.log(f"supervisor: gateway exited with {self.child.poll()}; restarting")
            self._restart()
            if not self.ready(self.child):
                self.log("supervisor: restarted gateway " + self._why_not_ready())
        try:
            candidate = self.fetch(f"/internal/config/candidate?pod={self.pod}")
            if candidate:
                self._canary(candidate)
                return
            active = self.fetch(self._active_path())
        except Unreachable as e:
            self.log(f"supervisor: control plane unreachable ({e}); still serving current config")
            return
        if not active:
            if self._unaccepted_first:
                # The report was lost, and a cancelled version isn't offered again.
                self._report(self.current_id, True, None)
            return
        if active["sha256"] == self.current_sha:
            self._unaccepted_first = False
            # Same bytes, new id: a publish whose render did not change (a fleet.mcp /
            # fleet.inference edit, a same-value save; a fleet.policy edit to a
            # gateway-accepted key DOES move the bytes) leaves gateway.yaml untouched, so the
            # peer never needs a restart -- it ADOPTS the id so its pod_status row converges
            # on what it is, in fact, serving.
            if active["id"] != self.current_id:
                self.log(f"supervisor: active is now v{active['id']} with unchanged bytes; "
                         "adopting the id without a restart")
                self.current_id = active["id"]
            return
        delay = random.uniform(0, self.jitter_seconds)
        self.log(f"supervisor: active is now v{active['id']}; applying in {delay:.0f}s")
        time.sleep(delay)
        if self._apply(active["yaml"], active["sha256"]):
            self.current_id = active["id"]
            self._unaccepted_first = False

    def run_forever(self) -> None:
        self.boot()
        while True:
            time.sleep(self.poll_seconds)
            try:
                self.tick()
            except Exception as e:  # never let a poll error kill PID 1
                self.log(f"supervisor: tick error: {e!r}")
                traceback.print_exc()

    def stop(self) -> None:
        self._terminate()

    # ---- helpers ----

    def _canary(self, candidate: dict) -> None:
        vid = candidate["id"]
        # The gateway may have died since. Or, after a cancel, this replica went back to the active
        # version, and somebody publishes the same version again. A good verdict must not make it
        # active without a run.
        if self._verdicts.get(vid, (False,))[0] and not self._runs(candidate["sha256"]):
            del self._verdicts[vid]
        if vid not in self._verdicts:
            self.log(f"supervisor: canarying candidate v{vid}")
            first = self.current_text is None
            try:
                ok = self._runs(candidate["sha256"]) or self._apply(
                    candidate["yaml"], candidate["sha256"])
                failure = None if ok else self.last_error
            except Exception as e:
                # A supervisor-side failure (ENOSPC on /tmp, missing binary, payload
                # drift) must still reach the store, or the claim is held by a live
                # pod forever and nothing else can ever be published.
                ok, failure = False, f"supervisor error applying candidate: {e!r}"
                self.log(f"supervisor: {failure}")
            self._verdicts[vid] = (ok, failure)
            if ok:
                self.current_id = vid
                self._unaccepted_first = self._unaccepted_first or first
            elif first:
                # Nothing was restored, so a config that hung could still become ready.
                self._drop_child()
        else:
            self.log(f"supervisor: re-reporting candidate v{vid} (earlier report not accepted)")
        self._report(vid, *self._verdicts[vid])

    def _report(self, vid: int, ok: bool, failure: str | None) -> None:
        answer = self.post(
            f"/internal/config/{vid}/report",
            {"pod": self.pod, "ok": ok, "failure": failure},
        )
        if answer is None:
            return
        self._verdicts.pop(vid, None)
        if ok and self._unaccepted_first:
            if answer.get("error") == 409:
                self.log(f"supervisor: v{vid} was withdrawn and there is no previous config; "
                         "stopping the gateway")
                self._forget_running()
            elif "error" not in answer:
                self._unaccepted_first = False

    def _forget_running(self) -> None:
        self._drop_child()
        path = self.last_good_path
        try:
            if path and path.exists() and path.read_text() == self.current_text:
                path.unlink()
        except OSError as e:
            self.log(f"supervisor: could not remove last-good {path}: {e}")
        self.current_text = self.current_sha = self.current_id = None
        self._unaccepted_first = False
        self._verdicts.clear()   # a version that is published again must run again

    def _drop_child(self) -> None:
        """Stop the gateway for good: tick() restarts a child that is only dead."""
        self._terminate()
        self.child = None

    def _runs(self, sha: str) -> bool:
        """The gateway runs this text and is ready, so a restart would show nothing new."""
        return (sha == self.current_sha and self.child is not None
                and self.child.poll() is None and self.ready(self.child, STILL_READY_SECONDS))

    def _apply(self, text: str, sha: str | None) -> bool:
        """Write + restart + wait ready. `sha` is the control plane's identity for
        this text (sha256 of the rendered yaml); it is what the active-sha poll
        compares against, so it is recorded as given, never recomputed."""
        previous, previous_sha = self.current_text, self.current_sha
        # Unknown until a gateway is ready. If a step below raises, or the previous config
        # doesn't come back, the next poll applies the active version.
        self.current_sha = None
        self._write(text)
        self._restart()
        if self.ready(self.child):
            self.current_text, self.current_sha = text, sha
            if self.last_good_path is not None:
                try:
                    self._write_to(self.last_good_path, text)   # only after readiness
                except OSError as e:
                    self.log(f"supervisor: could not write last-good {self.last_good_path}: {e} "
                             "(the on-disk last-good is now stale)")
            return True
        self.last_error = f"gateway {self._why_not_ready()}"
        if previous is not None:
            self.last_error += "; previous restored"
        detail = self._tail_text()
        if detail:
            self.last_error += "\n--- gateway stderr (last lines) ---\n" + detail
        if previous is None:
            self.log("supervisor: readiness failed; no previous config to restore")
        else:
            self.log("supervisor: readiness failed; restoring previous config")
            self._write(previous)
            self._restart()
            if self.ready(self.child):
                self.current_sha = previous_sha
            else:
                self.log("supervisor: previous config did NOT come back ready either")
                self.last_error += ("\nWARNING: restoring the previous config also failed: "
                                    + self._why_not_ready())
                detail = self._tail_text()
                if detail:
                    self.last_error += "\n--- restore stderr (last lines) ---\n" + detail
        return False

    def _why_not_ready(self) -> str:
        """Exit vs hang are different incidents; say which (and the status) every time."""
        rc = self.child.poll() if self.child is not None else None
        if rc is not None:
            return f"exited with status {rc} before becoming ready"
        return "did not become ready within the timeout"

    def _tail_text(self) -> str:
        tail = getattr(self.child, "tail", None)
        return tail.text() if tail else ""

    def _write(self, text: str) -> None:
        self._write_to(self.config_path, text)

    @staticmethod
    def _write_to(path: Path, text: str) -> None:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(text)
        os.replace(tmp, path)  # atomic on the same filesystem

    def _terminate(self) -> None:
        if self.child is not None and self.child.poll() is None:
            # SIGTERM can reach this process while it waits below, for a change of the config. A
            # second signal would make the gateway cut its open requests.
            if self._signalled is not self.child:
                self.child.terminate()
                self._signalled = self.child
            try:
                self.child.wait(timeout=self.stop_seconds)
            except subprocess.TimeoutExpired:
                self.log(f"supervisor: the gateway didn't stop within {self.stop_seconds}s "
                         "(STOP_TIMEOUT_SECONDS); killing it, which cuts its open requests")
                self.child.kill()
                self.child.wait()

    def _restart(self) -> None:
        self._terminate()
        self.child = self.spawn(self.config_path)


# ---- real implementations, wired from env ----


def _http(base: str, token: str):
    def _body(e: urllib.error.HTTPError) -> str:
        try:
            return e.read().decode("utf-8", "replace")[:300]
        except OSError:
            return ""

    def fetch(path: str):
        req = urllib.request.Request(base + path, headers={"Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                if resp.status == 204:
                    return None
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            body = _body(e)
            if e.code == 404:
                # "no active version" -- log the control plane's own detail so a wrong
                # URL or an unconfigured console is distinguishable from an empty store.
                print(f"supervisor: {path} -> HTTP 404: {body}", file=sys.stderr)
                return None
            if e.code in (401, 403):
                print(f"supervisor: {path} -> HTTP {e.code}: {body} (token mismatch? "
                      "treating as no active version: last-good / the fallback file keeps "
                      "serving)", file=sys.stderr)
                return None
            if e.code < 500:
                # Any other 4xx (422 on a bad query, 409, 429) is an ANSWER, not an outage:
                # retrying it forever would starve the boot files.
                print(f"supervisor: {path} -> HTTP {e.code}: {body} (unexpected answer; "
                      "treating as no active version)", file=sys.stderr)
                return None
            raise Unreachable(f"HTTP {e.code}: {body}") from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise Unreachable(str(e)) from None

    def post(path: str, body: dict):
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            base + path, data=data, method="POST",
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            print(f"supervisor: POST {path} -> HTTP {e.code}: {_body(e)}", file=sys.stderr)
            if 400 <= e.code < 500:
                # The store answered (409: cancelled / reclaimed by another pod, 401,
                # 404): definitive, so the caller must not keep re-posting it.
                return {"error": e.code}
            return None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            print(f"supervisor: POST {path} failed: {e}", file=sys.stderr)
            return None

    return fetch, post


def _ready_probe(port: int, timeout_seconds: int):
    url = f"http://127.0.0.1:{port}/readyz"

    def ready(child=None, timeout_seconds=timeout_seconds) -> bool:
        deadline = time.monotonic() + timeout_seconds
        while time.monotonic() < deadline:
            # A candidate that exits (Zod refusal in <1 s) cannot become ready: stop
            # waiting so /healthz is dark for seconds, not the whole timeout -- a
            # liveness probe with a short failure window CAN kill the pod mid-canary, and
            # the same pod re-claims the candidate after the restart.
            if child is not None and child.poll() is not None:
                return False
            try:
                with urllib.request.urlopen(url, timeout=3) as resp:
                    if resp.status == 200:
                        return True
            except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException):
                pass   # not up yet (or mid-boot garbage on the port); keep polling
            time.sleep(2)
        return False

    return ready


def main() -> None:
    env = os.environ
    base = env["CONTROL_PLANE_URL"].rstrip("/")
    token = env["CONTROL_PLANE_TOKEN"]
    claude_bin = env.get("CLAUDE_BIN", "/usr/local/bin/claude")
    ready_timeout = int(env.get("READY_TIMEOUT_SECONDS", "60"))
    # The gateway gives open requests 25 s (CLAUDE_GATEWAY_DRAIN_TIMEOUT_MS), then it exits.
    stop_seconds = int(env.get("STOP_TIMEOUT_SECONDS", "30"))
    if stop_seconds < 1:
        raise SystemExit(f"supervisor: STOP_TIMEOUT_SECONDS={stop_seconds} must be at least 1")
    # A canary whose candidate HANGS not-ready (and whose restore hangs too) costs up
    # to 2 x ready timeout + 2 x stop timeout + ~2 s tail drain, and the ready probe can
    # pass each deadline by 5 s; a boot-exit costs seconds (child-exit short-circuit).
    # Past the store's 5-minute STALE_CLAIM another pod would steal the claim mid-canary
    # and this pod's report would be refused -- refuse to start instead. 140 keeps the
    # worst case under 300 s.
    if ready_timeout + stop_seconds > 140:
        raise SystemExit(
            f"supervisor: READY_TIMEOUT_SECONDS={ready_timeout} and "
            f"STOP_TIMEOUT_SECONDS={stop_seconds} are too large for the 5-minute "
            "stale-claim window; keep their sum <= 140"
        )
    fetch, post = _http(base, token)
    # A config can send any variable of the gateway to a server that it names.
    gateway_env = {k: v for k, v in env.items() if k != "CONTROL_PLANE_TOKEN"}

    def spawn(config_path: Path):
        # stdout is inherited (kubectl logs); stderr is teed so a failed canary
        # can report the binary's boot error:
        # everything the binary prints -- config.load, [gateway] info lines, and
        # validation errors -- goes to stderr; stdout is empty.
        child = subprocess.Popen(
            [claude_bin, "gateway", "--config", str(config_path)], stderr=subprocess.PIPE,
            env=gateway_env,
        )
        child.tail = Tail(child.stderr)
        return child

    sup = Supervisor(
        fetch=fetch,
        post=post,
        spawn=spawn,
        ready=_ready_probe(int(env.get("GATEWAY_PORT", "8080")), ready_timeout),
        pod=env.get("POD_NAME") or env.get("HOSTNAME", "unknown-pod"),
        config_path=Path(env.get("GATEWAY_CONFIG_PATH", "/tmp/gateway.yaml")),
        fallback_path=Path(env["FALLBACK_CONFIG_PATH"])
        if env.get("FALLBACK_CONFIG_PATH") else None,
        poll_seconds=int(env.get("POLL_SECONDS", "30")),
        last_good_path=Path(env.get("LAST_GOOD_PATH", "/tmp/last-good.yaml")),
        boot_retry_max_seconds=int(env.get("BOOT_RETRY_MAX_SECONDS", "30")),
        stop_seconds=stop_seconds,
    )

    def _term(signum, frame):
        sup.stop()
        sys.exit(0)

    signal.signal(signal.SIGTERM, _term)
    signal.signal(signal.SIGINT, _term)
    sup.run_forever()


if __name__ == "__main__":
    main()
