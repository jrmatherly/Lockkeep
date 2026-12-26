import importlib.util
import io
import subprocess
import sys
import time
from pathlib import Path

import pytest

SUP = Path(__file__).resolve().parents[1] / "gateway" / "supervisor.py"
spec = importlib.util.spec_from_file_location("supervisor", SUP)
supervisor = importlib.util.module_from_spec(spec)
sys.modules["supervisor"] = supervisor
spec.loader.exec_module(supervisor)


class FakeTail:
    def __init__(self, text):
        self._text = text

    def text(self):
        return self._text


class FakeChild:
    def __init__(self, tail=None):
        self.terminated = False
        self.exit_code = None
        self.tail = tail

    def poll(self):
        return self.exit_code

    def terminate(self):
        self.terminated = True
        self.exit_code = 0

    def wait(self, timeout=None):
        return self.exit_code

    def kill(self):
        self.exit_code = -9


class Harness:
    """Fakes for fetch/post/spawn/ready with scripted responses."""

    def __init__(self, tmp_path, active=None, candidate=None, ready_script=None, tails=None,
                 active_script=None, candidate_script=None):
        self.active = active
        self.candidate = candidate
        self.ready_script = list(ready_script or [True])
        self.tails = list(tails or [])
        # Scripted answers for each poll, consumed first; an Exception item is raised.
        self.active_script = list(active_script or [])
        self.candidate_script = list(candidate_script or [])
        self.candidate_paths = []
        self.active_paths = []
        self.ready_timeouts = []
        self.posts = []
        self.spawned = []
        self.config_path = tmp_path / "gateway.yaml"

    def fetch(self, path):
        if path.startswith("/internal/config/candidate"):
            self.candidate_paths.append(path)
            return self._next(self.candidate_script, self.candidate)
        if path.startswith("/internal/config/active"):
            self.active_paths.append(path)
            return self._next(self.active_script, self.active)
        raise AssertionError(path)

    @staticmethod
    def _next(script, default):
        item = script.pop(0) if script else default
        if isinstance(item, Exception):
            raise item
        return item

    def post(self, path, body):
        self.posts.append((path, body))
        return {"state": "active" if body["ok"] else "failed"}

    def spawn(self, config_path):
        self.spawned.append(config_path.read_text())
        tail = FakeTail(self.tails.pop(0)) if self.tails else None
        return FakeChild(tail=tail)

    def ready(self, child=None, timeout_seconds=None):
        self.ready_timeouts.append(timeout_seconds)
        return self.ready_script.pop(0) if self.ready_script else True

    def make(self, **kw):
        return supervisor.Supervisor(
            fetch=self.fetch, post=self.post, spawn=self.spawn, ready=self.ready,
            pod="pod-a", config_path=self.config_path, jitter_seconds=0, **kw,
        )


@pytest.fixture
def sleeps(monkeypatch):
    """Record boot back-off sleeps instead of sleeping. Opt-in (not autouse): the Tail
    tests below need the REAL time.sleep, and supervisor.time is the same module."""
    recorded = []

    def sleep(seconds):
        recorded.append(seconds)
        assert len(recorded) < 20, "boot() never returned"
    monkeypatch.setattr(supervisor.time, "sleep", sleep)
    yield recorded


def test_boot_uses_active(tmp_path):
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"})
    s = h.make()
    s.boot()
    assert h.spawned == ["a: 1\n"] and s.current_sha == "s1" and s.current_id == 1


def test_boot_falls_back_to_file_when_no_active(tmp_path):
    fallback = tmp_path / "fallback.yaml"
    fallback.write_text("fallback: true\n")
    h = Harness(tmp_path, active=None)
    s = h.make(fallback_path=fallback)
    s.boot()
    assert h.spawned == ["fallback: true\n"] and s.current_id is None


def test_boot_without_any_config_waits_instead_of_exiting(tmp_path, sleeps):
    h = Harness(tmp_path, active_script=[None, None, {"id": 1, "sha256": "s1", "yaml": "a: 1\n"}])
    logged: list[str] = []
    s = h.make(log=logged.append)
    s.boot()
    assert h.spawned == ["a: 1\n"] and sleeps == [5, 10]
    # The on-call reader's only pointer: this line must name the runbook (gateway/README.md).
    assert sum('see gateway/README.md "Recovery"' in line for line in logged) == 2, logged


GOOD = {"id": 2, "sha256": "s2", "yaml": "a: 2\n"}
BROKEN = {"id": 1, "sha256": "s1", "yaml": "broken\n"}


def test_boot_claims_a_first_candidate(tmp_path, sleeps):
    h = Harness(tmp_path, candidate=GOOD)
    s = h.make()
    s.boot()
    assert h.spawned == ["a: 2\n"] and s.current_id == 2 and s.current_sha == "s2"
    assert h.posts == [
        ("/internal/config/2/report", {"pod": "pod-a", "ok": True, "failure": None})]
    assert h.candidate_paths == ["/internal/config/candidate?pod=pod-a"] and sleeps == []


def test_boot_keeps_waiting_after_a_failed_first_candidate(tmp_path, sleeps):
    h = Harness(tmp_path, candidate_script=[BROKEN, None, GOOD], ready_script=[False, True],
                tails=["zod: refused"])
    children, spawn = _spawn_recording(h)
    s = h.make()
    s.spawn = spawn
    running_while_waiting = []
    fetch = h.fetch

    def recording_fetch(path):
        running_while_waiting.append(any(c.poll() is None for c in children))
        return fetch(path)
    s.fetch = recording_fetch
    s.boot()
    assert h.spawned == ["broken\n", "a: 2\n"] and s.current_id == 2
    assert not any(running_while_waiting)   # a refused config must not serve later
    assert [(path, body["ok"]) for path, body in h.posts] == [
        ("/internal/config/1/report", False), ("/internal/config/2/report", True)]
    failure = h.posts[0][1]["failure"]
    assert "did not become ready" in failure and "zod: refused" in failure
    assert "previous" not in failure        # there was none to restore
    assert sleeps == [2, 4]


def test_boot_reports_a_failed_first_candidate_again_without_applying_it(tmp_path, sleeps):
    h = Harness(tmp_path, candidate_script=[BROKEN, BROKEN, GOOD], ready_script=[False, True])
    answers = [None, {"state": "failed"}, {"state": "active"}]
    posts = []

    def post(path, body):
        posts.append((path, body["ok"]))
        return answers.pop(0)
    h.post = post
    s = h.make()
    s.boot()
    assert h.spawned == ["broken\n", "a: 2\n"] and s.current_id == 2 and s._verdicts == {}
    assert posts == [("/internal/config/1/report", False)] * 2 + [
        ("/internal/config/2/report", True)]


def answering(h, *answers):
    """Script what the console answers to the reports. `h.posts` still records them."""
    left = list(answers)

    def post(path, body):
        h.posts.append((path, body))
        return left.pop(0) if left else {"state": "active"}
    h.post = post


NEXT = {"id": 3, "sha256": "s3", "yaml": "a: 3\n"}


def test_boot_stops_a_first_version_that_was_cancelled(tmp_path, sleeps):
    last_good = tmp_path / "last-good.yaml"
    h = Harness(tmp_path, candidate_script=[GOOD, None, NEXT])
    answering(h, {"error": 409})
    children, spawn = _spawn_recording(h)
    s = h.make(last_good_path=last_good)
    s.spawn = spawn
    fetch, seen = h.fetch, []

    def recording_fetch(path):
        seen.append((any(c.poll() is None for c in children), last_good.exists()))
        return fetch(path)
    s.fetch = recording_fetch
    s.boot()
    assert h.spawned == ["a: 2\n", "a: 3\n"] and s.current_id == 3 and s.current_sha == "s3"
    assert set(seen) == {(False, False)}
    assert "current_sha=&current_id=" in h.active_paths[1] and sleeps == [2, 4]


def test_boot_takes_the_active_version_when_another_pod_took_over_the_claim(tmp_path, sleeps):
    h = Harness(tmp_path, active_script=[None], active=GOOD, candidate_script=[GOOD])
    answering(h, {"error": 409})
    s = h.make()
    s.boot()
    assert h.spawned == ["a: 2\n"] * 2 and s.current_id == 2 and s.child.poll() is None


@pytest.mark.parametrize("still_offered", [True, False])
def test_tick_stops_a_first_version_that_was_cancelled_after_a_lost_report(
        tmp_path, still_offered):
    last_good = tmp_path / "last-good.yaml"
    h = Harness(tmp_path, candidate=GOOD)
    answering(h, None, {"error": 409})
    s = h.make(last_good_path=last_good)
    s.boot()
    first = s.child
    h.candidate = GOOD if still_offered else None
    s.tick()
    assert first.terminated and not last_good.exists()
    assert s.current_text is s.current_sha is s.current_id is None
    h.candidate = None
    s.tick()
    assert h.spawned == ["a: 2\n"] and len(h.posts) == 2   # nothing restarts from the file
    h.active = NEXT
    s.tick()
    assert h.spawned == ["a: 2\n", "a: 3\n"] and s.current_id == 3


def test_a_withdrawn_gateway_forgets_the_verdicts_that_were_never_sent(tmp_path):
    h = Harness(tmp_path, candidate=GOOD)
    answering(h, None, {"error": 409})
    s = h.make()
    s.boot()
    h.candidate = NEXT      # GOOD was cancelled, and NEXT is cancelled during its try
    s.tick()
    h.candidate = GOOD      # published again: it must run before it is reported
    s.tick()
    assert h.spawned == ["a: 2\n", "a: 3\n", "a: 2\n"] and s.current_id == 2


def test_a_refused_version_after_a_cancelled_one_is_not_restarted(tmp_path):
    h = Harness(tmp_path, candidate=GOOD, ready_script=[True, False])
    answering(h, None, {"error": 409}, {"state": "failed"})
    s = h.make()
    s.boot()
    s.tick()
    h.candidate = BROKEN
    s.tick()
    h.candidate = None
    s.tick()
    assert h.spawned == ["a: 2\n", "broken\n"]


@pytest.mark.parametrize("answer", [{"error": 401}, {"error": 403}, {"error": 404}, None])
def test_only_a_409_stops_a_first_version(tmp_path, answer):
    h = Harness(tmp_path, candidate=GOOD)
    answering(h, answer, answer, answer)
    s = h.make()
    s.boot()
    s.tick()
    h.candidate = None
    s.tick()
    assert h.spawned == ["a: 2\n"] and s.child.poll() is None and s.current_id == 2


def test_an_accepted_first_version_survives_a_later_cancel(tmp_path):
    h = Harness(tmp_path, candidate=GOOD)
    s = h.make()
    s.boot()
    h.active, h.candidate = GOOD, NEXT
    answering(h, {"error": 409})
    s.tick()
    assert s.child.poll() is None and s.current_id == 3
    h.candidate = None
    s.tick()
    assert h.spawned[-1] == "a: 2\n" and s.current_id == 2


@pytest.mark.parametrize("active", [GOOD, {"id": 9, "sha256": "s9", "yaml": "a: 9\n"}],
                         ids=["the same version", "another version"])
def test_an_active_version_ends_the_wait_for_a_lost_report(tmp_path, active):
    """The console had stored the report, so a later cancel must not stop the gateway."""
    h = Harness(tmp_path, candidate=GOOD)
    answering(h, None, {"error": 409})
    s = h.make()
    s.boot()
    h.candidate, h.active = None, active
    s.tick()
    h.candidate = NEXT                      # cancelled during its try
    s.tick()
    assert s.child is not None and s.child.poll() is None


def test_a_cancelled_candidate_leaves_a_fallback_pod_running(tmp_path):
    fallback = tmp_path / "fallback.yaml"
    fallback.write_text("fallback: true\n")
    h = Harness(tmp_path, candidate=GOOD)
    answering(h, {"error": 409})
    s = h.make(fallback_path=fallback)
    s.boot()
    s.tick()
    assert s.child.poll() is None and s.current_id == 2


def test_boot_backs_off_while_a_report_is_only_sent_again(tmp_path, sleeps):
    h = Harness(tmp_path, candidate_script=[BROKEN] * 4 + [GOOD], ready_script=[False, True])
    answering(h, None, None, None)
    h.make().boot()
    assert sleeps == [2, 4, 8, 16]


def test_boot_logs_why_it_still_waits(tmp_path, sleeps):
    h = Harness(tmp_path, ready_script=[False, True], candidate_script=[
        None, BROKEN, supervisor.Unreachable("refused"), GOOD])
    logged = []
    h.make(log=logged.append).boot()
    waits = [line for line in logged if "retrying in" in line]
    assert len(waits) == 3, waits
    assert "no active version and no fallback" in waits[0]
    assert "v1 is not in use" in waits[1]
    assert "control plane unreachable (refused)" in waits[2]
    assert sum("store empty" in line for line in logged) == 1


def test_boot_prefers_the_fallback_over_a_candidate(tmp_path, sleeps):
    fallback = tmp_path / "fallback.yaml"
    fallback.write_text("fallback: true\n")
    h = Harness(tmp_path, candidate=GOOD)
    h.make(fallback_path=fallback).boot()
    assert h.spawned == ["fallback: true\n"] and h.candidate_paths == []


def test_boot_survives_a_console_that_goes_away_between_the_two_calls(tmp_path, sleeps):
    h = Harness(tmp_path, candidate_script=[supervisor.Unreachable("refused"), GOOD])
    s = h.make()
    s.boot()
    assert h.spawned == ["a: 2\n"] and s.current_id == 2 and sleeps == [5]


def test_candidate_ok_is_reported_and_kept(tmp_path):
    h = Harness(
        tmp_path,
        active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"},
        candidate={"id": 2, "sha256": "s2", "yaml": "a: 2\n"},
    )
    s = h.make()
    s.boot()
    s.tick()
    assert h.spawned == ["a: 1\n", "a: 2\n"]
    assert h.posts == [
        ("/internal/config/2/report", {"pod": "pod-a", "ok": True, "failure": None})
    ]
    assert s.current_sha == "s2" and s.current_id == 2


def same_text_candidate(tmp_path, **kw):
    text = {"sha256": "s1", "yaml": "a: 1\n"}
    return Harness(tmp_path, active={"id": 1, **text}, candidate={"id": 2, **text}, **kw)


def test_a_candidate_with_the_running_text_is_ok_without_a_restart(tmp_path):
    h = same_text_candidate(tmp_path)
    s = h.make()
    s.boot()
    s.tick()
    assert h.spawned == ["a: 1\n"] and not s.child.terminated
    assert h.posts == [
        ("/internal/config/2/report", {"pod": "pod-a", "ok": True, "failure": None})]
    assert s.current_sha == "s1" and s.current_id == 2
    # Short, or a gateway that hangs would add a whole ready timeout to the canary.
    assert h.ready_timeouts == [None, supervisor.STILL_READY_SECONDS]


def test_a_candidate_with_the_running_text_is_applied_when_the_gateway_is_not_ready(tmp_path):
    h = same_text_candidate(tmp_path, ready_script=[True, False, True])
    s = h.make()
    s.boot()
    s.tick()
    assert h.spawned == ["a: 1\n"] * 2 and h.posts[0][1]["ok"] is True


def test_a_candidate_with_the_running_text_is_applied_when_the_gateway_exited(tmp_path):
    h = same_text_candidate(tmp_path)
    s = h.make()
    s.boot()
    s.child.exit_code = 1
    s._canary(h.candidate)
    assert h.spawned == ["a: 1\n"] * 2 and h.posts[0][1]["ok"] is True


def test_an_apply_that_raises_makes_the_next_poll_apply_the_active_version(tmp_path):
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"},
                candidate={"id": 2, "sha256": "s2", "yaml": "a: 2\n"})
    s = h.make()
    s.boot()

    def broken(config_path):
        raise OSError("no such binary")
    s.spawn = broken
    s.tick()
    assert h.posts[0][1]["ok"] is False and h.config_path.read_text() == "a: 2\n"
    s.spawn, h.candidate = h.spawn, None
    s.tick()
    # The dead gateway restarts on the text in the file first.
    assert h.spawned == ["a: 1\n", "a: 2\n", "a: 1\n"] and s.current_sha == "s1"


def test_the_ready_probe_takes_a_shorter_timeout(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(supervisor.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(supervisor.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))

    def refused(*a, **k):
        raise OSError("refused")
    monkeypatch.setattr(supervisor.urllib.request, "urlopen", refused)
    ready = supervisor._ready_probe(1, 60)
    assert not ready(FakeChild(), 3) and now[0] < 6
    assert not ready(FakeChild()) and now[0] > 60


def test_candidate_failure_restores_previous_and_reports_the_tail(tmp_path):
    h = Harness(
        tmp_path,
        active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"},
        candidate={"id": 2, "sha256": "s2", "yaml": "broken\n"},
        ready_script=[True, False, True],  # boot ok, candidate fails, restore ok
        tails=["boot ok", "config error: unknown key not_a_real_section", "boot ok"],
    )
    s = h.make()
    s.boot()
    s.tick()
    assert h.spawned == ["a: 1\n", "broken\n", "a: 1\n"]
    path, body = h.posts[0]
    assert path == "/internal/config/2/report" and body["ok"] is False
    assert "did not become ready within the timeout; previous restored" in body["failure"]
    assert "unknown key not_a_real_section" in body["failure"]
    assert s.current_sha == "s1" and s.current_id == 1
    assert h.config_path.read_text() == "a: 1\n"


def test_new_active_sha_triggers_apply(tmp_path):
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"})
    s = h.make()
    s.boot()
    h.active = {"id": 3, "sha256": "s3", "yaml": "a: 3\n"}
    s.tick()
    assert h.spawned[-1] == "a: 3\n" and s.current_id == 3


def test_unchanged_active_does_nothing(tmp_path):
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"})
    s = h.make()
    s.boot()
    s.tick()
    assert h.spawned == ["a: 1\n"] and h.posts == []


def test_same_bytes_new_id_adopts_the_id_without_a_restart(tmp_path):
    """A fleet-only publish changes the version id but not gateway.yaml. The
    canary's peer must converge its current_id -- so /config's pods table and the
    ?current_id= it polls with name the served version -- WITHOUT a child restart."""
    h = Harness(tmp_path, active={"id": 4, "sha256": "s4", "yaml": "a: 4\n"})
    s = h.make()
    s.boot()
    h.active = {"id": 5, "sha256": "s4", "yaml": "a: 4\n"}
    s.tick()
    assert h.spawned == ["a: 4\n"] and h.posts == []          # no restart, no report
    assert s.current_id == 5 and s.current_sha == "s4"
    s.tick()
    assert "current_id=5" in h.active_paths[-1]               # the next poll says so


def test_dead_child_is_restarted(tmp_path):
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"})
    s = h.make()
    s.boot()
    s.child.exit_code = 1
    s.tick()
    assert len(h.spawned) == 2


def test_control_plane_unreachable_keeps_running(tmp_path):
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"})
    s = h.make()
    s.boot()

    def down(path):
        return None

    s.fetch = down
    s.tick()
    assert h.spawned == ["a: 1\n"] and s.current_sha == "s1"


def test_stop_terminates_child(tmp_path):
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"})
    s = h.make()
    s.boot()
    s.stop()
    assert s.child.terminated


@pytest.mark.parametrize("settings,killed", [({}, False), ({"stop_seconds": 20}, True)])
def test_the_gateway_may_finish_its_open_requests(tmp_path, settings, killed):
    """The gateway itself gives them 25 seconds."""
    class Busy(FakeChild):
        def terminate(self):
            self.terminated = True

        def wait(self, timeout=None):
            if self.exit_code is None and timeout < 26:
                raise subprocess.TimeoutExpired("gateway", timeout)
            self.exit_code = 0 if self.exit_code is None else self.exit_code
            return self.exit_code

    logs = []
    s = Harness(tmp_path).make(log=logs.append, **settings)
    child = s.child = Busy()
    s.stop()
    assert child.terminated and (child.exit_code == -9) == killed
    # Else nobody can see why an answer was cut.
    assert ["STOP_TIMEOUT_SECONDS" in line for line in logs] == [True] * killed


def test_a_stop_during_a_change_of_the_config_signals_only_once(tmp_path):
    """A second signal makes the gateway cut its open requests."""
    class Busy(FakeChild):
        signals = waits = 0

        def terminate(self):
            self.signals += 1

        def wait(self, timeout=None):
            self.waits += 1
            if self.waits == 1:
                s.stop()        # SIGTERM reaches the pod while the gateway is still busy
                assert self.exit_code == 0      # else the container ends before the answers
            self.exit_code = 0
            return self.exit_code

    s = Harness(tmp_path).make()
    old = s.child = Busy()
    s.config_path.write_text("a: 1\n")
    s._restart()
    assert old.signals == 1
    s.stop()
    assert s.child is not old and s.child.terminated    # the next one gets its own signal


def run_main(monkeypatch, handlers=None, **env) -> supervisor.Supervisor:
    started, handlers = [], {} if handlers is None else handlers
    monkeypatch.setattr(supervisor.Supervisor, "run_forever", lambda s: started.append(s))
    monkeypatch.setattr(supervisor.signal, "signal", handlers.__setitem__)
    for name in ("READY_TIMEOUT_SECONDS", "STOP_TIMEOUT_SECONDS"):
        monkeypatch.delenv(name, raising=False)
    for name, value in {"CONTROL_PLANE_URL": "http://console:8080",
                        "CONTROL_PLANE_TOKEN": "example", **env}.items():
        monkeypatch.setenv(name, value)
    supervisor.main()
    return started[0]


@pytest.mark.parametrize("name", ["SIGTERM", "SIGINT"])
def test_a_signal_stops_the_gateway_before_the_supervisor_ends(monkeypatch, name):
    handlers = {}
    sup = run_main(monkeypatch, handlers)
    sup.child = FakeChild()
    with pytest.raises(SystemExit):
        handlers[getattr(supervisor.signal, name)](None, None)
    assert sup.child.terminated


@pytest.mark.parametrize("env,seconds", [
    ({}, 30),
    ({"STOP_TIMEOUT_SECONDS": "80"}, 80),
    ({"READY_TIMEOUT_SECONDS": "125", "STOP_TIMEOUT_SECONDS": "15"}, 15)])
def test_the_stop_time_is_a_setting(monkeypatch, env, seconds):
    assert run_main(monkeypatch, **env).stop_seconds == seconds


@pytest.mark.parametrize("env", [
    {"STOP_TIMEOUT_SECONDS": "81"}, {"READY_TIMEOUT_SECONDS": "111"},
    {"READY_TIMEOUT_SECONDS": "126", "STOP_TIMEOUT_SECONDS": "15"}])
def test_a_try_has_to_end_before_another_pod_may_take_it(monkeypatch, env):
    """Each of the two counts twice, and the console gives a try 300 seconds."""
    with pytest.raises(SystemExit, match="READY_TIMEOUT_SECONDS.*STOP_TIMEOUT_SECONDS.*140"):
        run_main(monkeypatch, **env)


@pytest.mark.parametrize("value", ["0", "-5"])
def test_the_gateway_always_gets_time_to_stop(monkeypatch, value):
    with pytest.raises(SystemExit, match="STOP_TIMEOUT_SECONDS"):
        run_main(monkeypatch, STOP_TIMEOUT_SECONDS=value)


def test_candidate_is_not_reapplied_while_report_is_unacked(tmp_path):
    """A lost report is retried, never re-canaried (that would restart the gateway each poll)."""
    h = Harness(
        tmp_path,
        active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"},
        candidate={"id": 2, "sha256": "s2", "yaml": "a: 2\n"},
    )
    posts = []

    def post(path, body):
        posts.append((path, body))
        return None if len(posts) < 3 else {"state": "active"}

    h.post = post
    s = h.make()
    s.boot()
    s.tick()
    s.tick()
    s.tick()
    assert h.spawned == ["a: 1\n", "a: 2\n"]
    assert len(posts) == 3 and all(b["ok"] for _, b in posts)
    assert s._verdicts == {}   # accepted on the third try


def test_a_good_verdict_counts_only_while_the_version_runs(tmp_path):
    """The report got lost, the version was cancelled, and somebody publishes it again."""
    active = {"id": 1, "sha256": "s1", "yaml": "a: 1\n"}
    h = Harness(tmp_path, active=active, candidate=GOOD, ready_script=[True, True, True, False])
    answering(h, None)
    s = h.make()
    s.boot()
    s.tick()
    h.candidate = None
    s.tick()
    assert s.current_id == 1
    h.candidate = GOOD
    s.tick()
    assert h.spawned == ["a: 1\n", "a: 2\n", "a: 1\n", "a: 2\n", "a: 1\n"]
    assert [body["ok"] for _, body in h.posts] == [True, False] and s.current_sha == "s1"


def test_a_good_verdict_ends_with_a_gateway_that_does_not_come_back(tmp_path):
    """The report got lost, and then the gateway died."""
    active = {"id": 1, "sha256": "s1", "yaml": "a: 1\n"}
    h = Harness(tmp_path, active=active, candidate=GOOD, ready_script=[True, True] + [False] * 5)
    answering(h, None)
    s = h.make()
    s.boot()
    s.tick()
    s.child.exit_code = 1
    s.tick()
    assert [body["ok"] for _, body in h.posts] == [True, False]
    h.candidate, h.ready_script = None, []
    s.tick()
    assert h.spawned[-1] == "a: 1\n" and s.current_id == 1


def test_supervisor_error_during_apply_is_reported_as_failure(tmp_path):
    h = Harness(
        tmp_path,
        active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"},
        candidate={"id": 2, "sha256": "s2", "yaml": "a: 2\n"},
    )
    s = h.make()
    s.boot()

    def broken_write(text):
        raise OSError(28, "No space left on device")

    s._write = broken_write
    s.tick()
    path, body = h.posts[0]
    assert path == "/internal/config/2/report" and body["ok"] is False
    assert "No space left" in body["failure"]
    assert s.current_id == 1


def test_restore_failure_forgets_the_sha_so_active_is_reapplied(tmp_path):
    h = Harness(
        tmp_path,
        active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"},
        candidate={"id": 2, "sha256": "s2", "yaml": "broken\n"},
        ready_script=[True, False, False, True],  # boot, candidate, restore, re-apply
    )
    s = h.make()
    s.boot()
    s.tick()
    assert s.current_sha is None
    assert "also failed: did not become ready" in h.posts[0][1]["failure"]
    h.candidate = None
    s.tick()   # active sha != None -> re-apply the active config
    assert h.spawned[-1] == "a: 1\n" and s.current_sha == "s1"


def test_run_forever_survives_a_tick_exception(tmp_path):
    import pytest

    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"})
    fetches = {"n": 0}

    def fetch(path):
        fetches["n"] += 1
        if fetches["n"] == 1:
            return h.active
        if fetches["n"] == 2:
            raise RuntimeError("boom")
        raise KeyboardInterrupt

    logs = []
    s = h.make(poll_seconds=0, log=logs.append)
    s.fetch = fetch
    with pytest.raises(KeyboardInterrupt):
        s.run_forever()
    assert any("tick error" in line for line in logs) and s.child.poll() is None


def test_definitive_rejection_clears_the_verdict(tmp_path):
    """A 4xx from the store (e.g. 409 after an admin cancel) is an answer, not an outage."""
    h = Harness(
        tmp_path,
        active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"},
        candidate={"id": 2, "sha256": "s2", "yaml": "a: 2\n"},
    )
    h.post = lambda path, body: {"error": 409}
    s = h.make()
    s.boot()
    s.tick()
    assert s._verdicts == {}


def test_ready_probe_short_circuits_when_the_child_exits():
    """A boot-failed candidate must not cost the full READY_TIMEOUT_SECONDS: the real
    probe returns as soon as the child is gone (nothing listens on the port anyway)."""
    import time

    ready = supervisor._ready_probe(port=1, timeout_seconds=30)   # port 1: nothing answers
    child = FakeChild()
    child.exit_code = 1
    t0 = time.monotonic()
    assert ready(child) is False
    assert time.monotonic() - t0 < 5


def test_ready_probe_rechecks_the_child_after_each_poll():
    """The exit check must run on every iteration, not only before the first probe."""
    import time

    class LateExit(FakeChild):
        polls = 0

        def poll(self):
            self.polls += 1
            return None if self.polls < 2 else 1

    ready = supervisor._ready_probe(port=1, timeout_seconds=30)
    child = LateExit()
    t0 = time.monotonic()
    assert ready(child) is False
    assert child.polls == 2 and time.monotonic() - t0 < 10   # one 2 s sleep, not 30 s


def test_apply_passes_the_child_to_ready(tmp_path):
    seen = []
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"})

    def ready(child=None):
        seen.append(child)
        return True

    s = supervisor.Supervisor(
        fetch=h.fetch, post=h.post, spawn=h.spawn, ready=ready,
        pod="pod-a", config_path=h.config_path, jitter_seconds=0,
    )
    s.boot()
    assert seen == [s.child] and s.child is not None


def _recording(script):
    """A ready() that records the child it was handed and answers from `script`."""
    seen = []

    def ready(child=None):
        seen.append(child)
        return script.pop(0)
    return seen, ready


def _spawn_recording(h):
    children, real_spawn = [], h.spawn

    def spawn(p):
        c = real_spawn(p)
        children.append(c)
        return c
    return children, spawn


def test_restore_path_passes_the_freshly_restarted_child(tmp_path):
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"},
                candidate={"id": 2, "sha256": "s2", "yaml": "broken\n"})
    children, spawn = _spawn_recording(h)
    seen, ready = _recording([True, False, True])   # boot, candidate, restore
    s = supervisor.Supervisor(fetch=h.fetch, post=h.post, spawn=spawn, ready=ready,
                              pod="pod-a", config_path=h.config_path, jitter_seconds=0)
    s.boot()
    s.tick()
    assert len(children) == 3 and seen == children   # each probe got the child just spawned


def test_tick_restart_passes_the_restarted_child(tmp_path):
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"})
    children, spawn = _spawn_recording(h)
    seen, ready = _recording([True, True])
    s = supervisor.Supervisor(fetch=h.fetch, post=h.post, spawn=spawn, ready=ready,
                              pod="pod-a", config_path=h.config_path, jitter_seconds=0)
    s.boot()
    s.child.exit_code = 1
    s.tick()
    assert seen == children and seen[1] is s.child


def test_failure_report_says_exited_vs_timed_out(tmp_path):
    """Exit and hang are different incidents: the report names which, with the status."""
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"},
                candidate={"id": 2, "sha256": "s2", "yaml": "broken\n"},
                ready_script=[True, False, True], tails=["", "zod: refused", ""])
    children, spawn = _spawn_recording(h)
    s = h.make()
    s.spawn = spawn
    s.boot()
    real_ready = s.ready

    def ready(child=None):   # the candidate child exits with 1 before the probe answers
        if len(children) == 2:
            child.exit_code = 1
        return real_ready(child)
    s.ready = ready
    s.tick()
    failure = h.posts[-1][1]["failure"]
    assert "exited with status 1 before becoming ready" in failure
    assert "zod: refused" in failure


def test_restore_failure_carries_the_restore_childs_stderr(tmp_path):
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"},
                candidate={"id": 2, "sha256": "s2", "yaml": "broken\n"},
                ready_script=[True, False, False], tails=["", "zod: candidate", "restore boom"])
    s = h.make()
    s.boot()
    s.tick()
    failure = h.posts[-1][1]["failure"]
    assert "--- gateway stderr (last lines) ---\nzod: candidate" in failure
    assert "restoring the previous config also failed: did not become ready" in failure
    assert "--- restore stderr (last lines) ---\nrestore boom" in failure


class _Slow(io.RawIOBase):
    def __init__(self):
        self.n = 0

    def readline(self, *a):
        self.n += 1
        if self.n == 1:
            return b"boot\n"
        if self.n == 2:
            time.sleep(0.3)
            return b"zod: refused\n"
        return b""


class _NeverEOF(io.RawIOBase):
    def readline(self, *a):
        time.sleep(3600)
        return b""


def test_tail_text_waits_for_the_last_stderr_line(monkeypatch):
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    assert supervisor.Tail(_Slow()).text().splitlines() == ["boot", "zod: refused"]


def test_tail_text_is_bounded_and_marks_a_still_open_pipe(monkeypatch):
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    t = supervisor.Tail(_NeverEOF())
    t0 = time.monotonic()
    out = t.text()
    assert time.monotonic() - t0 < 3
    assert "stderr still open" in out


def test_tail_drains_a_real_fast_exiting_child(monkeypatch):
    monkeypatch.setattr(sys, "stderr", io.StringIO())
    child = subprocess.Popen(
        [sys.executable, "-c", "import sys; sys.stderr.write('zod: bad key\\n'); sys.exit(1)"],
        stderr=subprocess.PIPE,
    )
    tail = supervisor.Tail(child.stderr)
    assert supervisor._ready_probe(port=1, timeout_seconds=5)(child) is False
    assert "zod: bad key" in tail.text() and "stderr still open" not in tail.text()


def test_boot_retries_until_the_console_answers(tmp_path, sleeps):
    h = Harness(tmp_path, active_script=[
        supervisor.Unreachable("refused"), supervisor.Unreachable("HTTP 503"),
        {"id": 3, "sha256": "s3", "yaml": "v: 3\n"},
    ])
    s = h.make(boot_retry_max_seconds=8)
    s.boot()
    assert h.spawned == ["v: 3\n"] and s.current_sha == "s3" and s.current_id == 3
    assert sleeps == [5, 8]            # 5 s, then doubled and capped at the max


def test_boot_never_gives_up_without_any_config(tmp_path, sleeps):
    down = [supervisor.Unreachable("refused")] * 6 + [{"id": 1, "sha256": "s1", "yaml": "a: 1\n"}]
    h = Harness(tmp_path, active_script=down)
    s = h.make()                        # default cap 30
    s.boot()
    assert h.spawned == ["a: 1\n"] and sleeps == [5, 10, 20, 30, 30, 30]


def test_boot_from_last_good_when_unreachable_then_poll_reapplies_active(tmp_path, sleeps):
    last_good = tmp_path / "last-good.yaml"
    last_good.write_text("good: 2\n")
    h = Harness(tmp_path, active_script=[supervisor.Unreachable("refused")],
                active={"id": 3, "sha256": "s3", "yaml": "v: 3\n"})
    s = h.make(last_good_path=last_good)
    s.boot()
    assert h.spawned == ["good: 2\n"] and s.current_sha is None and sleeps == []
    s.tick()                            # the console is back: active replaces last-good
    assert h.spawned[-1] == "v: 3\n" and s.current_sha == "s3"


def test_stale_last_good_that_fails_readiness_keeps_retrying_the_console(tmp_path, sleeps):
    last_good = tmp_path / "last-good.yaml"
    last_good.write_text("stale: true\n")
    h = Harness(tmp_path, ready_script=[False, True], active_script=[
        supervisor.Unreachable("refused"), {"id": 4, "sha256": "s4", "yaml": "v: 4\n"}])
    s = h.make(last_good_path=last_good)
    s.boot()                            # no SystemExit: last-good failed, console answered next
    assert h.spawned == ["stale: true\n", "v: 4\n"] and s.current_sha == "s4"
    assert sleeps == [5]


def test_fallback_is_used_when_the_console_says_no_active_or_refuses_the_token(tmp_path, sleeps):
    fallback = tmp_path / "fallback.yaml"
    fallback.write_text("fallback: true\n")
    h = Harness(tmp_path, active_script=[supervisor.Unreachable("refused"), None])
    s = h.make(fallback_path=fallback)
    s.boot()
    assert h.spawned == ["fallback: true\n"] and sleeps == [5]   # one retry, then the 404/401


def test_last_good_is_written_only_after_readiness(tmp_path):
    last_good = tmp_path / "last-good.yaml"
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"},
                candidate={"id": 2, "sha256": "s2", "yaml": "b: 2\n"},
                ready_script=[True, False, True])
    s = h.make(last_good_path=last_good)
    s.boot()
    assert last_good.read_text() == "a: 1\n"
    s.tick()                            # candidate v2 fails readiness, v1 restored
    assert last_good.read_text() == "a: 1\n"     # the bad candidate never became last-good


def test_last_good_write_failure_does_not_fail_the_apply(tmp_path, monkeypatch):
    last_good = tmp_path / "no-such-dir" / "last-good.yaml"   # parent missing -> OSError
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"})
    logs = []
    s = h.make(last_good_path=last_good)
    s.log = logs.append
    s.boot()
    assert s.current_sha == "s1" and any("last-good" in m for m in logs)


def test_last_good_path_must_differ_from_the_config_path(tmp_path):
    h = Harness(tmp_path)
    try:
        h.make(last_good_path=h.config_path)
    except ValueError as e:
        assert "LAST_GOOD_PATH" in str(e)
    else:
        raise AssertionError("expected ValueError")


def test_active_poll_reports_pod_and_current_sha(tmp_path):
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"})
    s = h.make()
    s.boot()
    s.tick()
    assert h.active_paths[0] == "/internal/config/active?pod=pod-a&current_sha=&current_id="
    assert h.active_paths[-1] == "/internal/config/active?pod=pod-a&current_sha=s1&current_id=1"


def test_tick_survives_an_unreachable_console(tmp_path):
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"})
    s = h.make()
    s.boot()
    h.active_script = [supervisor.Unreachable("refused")]
    s.tick()
    assert h.spawned == ["a: 1\n"] and s.current_sha == "s1"


def _http_error(code, body):
    import urllib.error

    def raiser(req, timeout):
        raise urllib.error.HTTPError(req.full_url, code, "x", {}, io.BytesIO(body))
    return raiser


def test_http_fetch_maps_status_codes(monkeypatch):
    import urllib.error
    fetch, _ = supervisor._http("http://console", "t")
    for code in (404, 401, 403):
        monkeypatch.setattr(supervisor.urllib.request, "urlopen", _http_error(code, b"x"))
        assert fetch("/internal/config/active") is None, code
    for code in (400, 409, 422, 429):   # an answer, not an outage
        monkeypatch.setattr(supervisor.urllib.request, "urlopen", _http_error(code, b"x"))
        assert fetch("/internal/config/active") is None, code
    for code in (500, 502, 503):
        monkeypatch.setattr(supervisor.urllib.request, "urlopen", _http_error(code, b"down"))
        with pytest.raises(supervisor.Unreachable, match=str(code)):
            fetch("/internal/config/active")

    def refuse(req, timeout):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(supervisor.urllib.request, "urlopen", refuse)
    with pytest.raises(supervisor.Unreachable):
        fetch("/internal/config/active")


@pytest.mark.parametrize("code, answer", [
    (401, {"error": 401}), (404, {"error": 404}), (409, {"error": 409}), (500, None), (503, None)])
def test_http_post_tells_an_answer_from_an_outage(monkeypatch, code, answer):
    """An answer ends a report, and after an outage it is sent again."""
    _, post = supervisor._http("http://console", "t")
    monkeypatch.setattr(supervisor.urllib.request, "urlopen", _http_error(code, b"x"))
    assert post("/internal/config/1/report", {}) == answer


def test_answered_no_active_prefers_last_good_over_the_fallback(tmp_path, sleeps):
    """401/403/404 all arrive as None; what this pod last served ready beats
    the mounted fallback."""
    last_good = tmp_path / "last-good.yaml"
    last_good.write_text("good: 2\n")
    fallback = tmp_path / "fallback.yaml"
    fallback.write_text("fallback: true\n")
    h = Harness(tmp_path, active_script=[None])
    s = h.make(last_good_path=last_good, fallback_path=fallback)
    s.boot()
    assert h.spawned == ["good: 2\n"] and s.current_sha is None and sleeps == []


def test_answered_no_active_with_a_stale_last_good_falls_to_the_fallback(tmp_path, sleeps):
    last_good = tmp_path / "last-good.yaml"
    last_good.write_text("stale: true\n")
    fallback = tmp_path / "fallback.yaml"
    fallback.write_text("fallback: true\n")
    h = Harness(tmp_path, active_script=[None], ready_script=[False, True])
    s = h.make(last_good_path=last_good, fallback_path=fallback)
    s.boot()
    assert h.spawned == ["stale: true\n", "fallback: true\n"] and sleeps == []


def test_boot_exits_with_the_reason_when_the_active_config_never_becomes_ready(tmp_path):
    h = Harness(tmp_path, active={"id": 1, "sha256": "s1", "yaml": "a: 1\n"},
                ready_script=[False], tails=["zod: refused"])
    s = h.make()
    with pytest.raises(SystemExit) as ei:
        s.boot()
    assert "active config did not become ready" in str(ei.value)
    assert "zod: refused" in str(ei.value)          # the binary's own stderr rides along


ACTIVE = {"id": 1, "sha256": "s1", "yaml": "a: 1\n"}


def test_boot_tries_a_corrected_version_when_the_active_one_does_not_start(tmp_path):
    """Otherwise the correction would wait for a gateway that only exits and starts again."""
    h = Harness(tmp_path, active=ACTIVE, candidate=GOOD, ready_script=[False, True],
                tails=["issuer gone"])
    children, spawn = _spawn_recording(h)
    s = h.make()
    s.spawn = spawn
    fetch, hung = h.fetch, []

    def recording_fetch(path):
        hung.append(any(c.poll() is None for c in children))
        return fetch(path)
    s.fetch = recording_fetch
    s.boot()
    assert h.spawned == ["a: 1\n", "a: 2\n"] and s.current_id == 2 and s.current_sha == "s2"
    assert h.posts == [
        ("/internal/config/2/report", {"pod": "pod-a", "ok": True, "failure": None})]
    assert hung == [False, False] and s.child.poll() is None


def test_boot_reports_a_corrected_version_that_fails_too_and_exits(tmp_path):
    h = Harness(tmp_path, active=ACTIVE, candidate=BROKEN | {"id": 2}, ready_script=[False] * 2,
                tails=["issuer gone", "zod: refused"])
    s = h.make()
    with pytest.raises(SystemExit) as ei:
        s.boot()
    assert "active config did not become ready" in str(ei.value)
    assert "issuer gone" in str(ei.value) and "zod" not in str(ei.value)
    (path, body), = h.posts
    assert path == "/internal/config/2/report" and body["ok"] is False
    assert "zod: refused" in body["failure"] and "previous" not in body["failure"]


def test_boot_exits_when_the_corrected_version_was_withdrawn(tmp_path):
    h = Harness(tmp_path, active=ACTIVE, candidate=GOOD, ready_script=[False, True])
    answering(h, {"error": 409})
    s = h.make()
    with pytest.raises(SystemExit, match="active config did not become ready"):
        s.boot()
    assert s.child is None


def test_boot_exits_with_the_reason_when_the_console_goes_away_after_the_active_version(tmp_path):
    h = Harness(tmp_path, active=ACTIVE, ready_script=[False], tails=["issuer gone"],
                candidate_script=[supervisor.Unreachable("refused")])
    with pytest.raises(SystemExit, match="issuer gone"):
        h.make().boot()


def test_boot_exits_when_the_fallback_never_becomes_ready(tmp_path):
    fallback = tmp_path / "fallback.yaml"
    fallback.write_text("broken\n")
    h = Harness(tmp_path, active_script=[None], ready_script=[False])
    s = h.make(fallback_path=fallback)
    with pytest.raises(SystemExit, match="fallback config did not become ready"):
        s.boot()


def test_the_gateway_starts_without_the_token_of_the_supervisor(tmp_path, monkeypatch):
    out = tmp_path / "env"
    claude = tmp_path / "claude"
    claude.write_text(f"#!/bin/sh\nenv > {out}\n")
    claude.chmod(0o755)
    monkeypatch.setenv("CONTROL_PLANE_URL", "http://console.example.com")
    monkeypatch.setenv("CONTROL_PLANE_TOKEN", "example-token")
    monkeypatch.setenv("GATEWAY_JWT_SECRET", "example-jwt")
    monkeypatch.setenv("CLAUDE_BIN", str(claude))
    monkeypatch.setattr(supervisor.signal, "signal", lambda *args: None)
    tokens = []
    monkeypatch.setattr(supervisor, "_http",
                        lambda base, token: tokens.append(token) or (None, None))
    monkeypatch.setattr(supervisor.Supervisor, "run_forever",
                        lambda self: self.spawn(tmp_path / "gateway.yaml").wait(10))
    supervisor.main()
    env = dict(line.split("=", 1) for line in out.read_text().splitlines() if "=" in line)
    assert "CONTROL_PLANE_TOKEN" not in env and "example-token" not in out.read_text()
    assert env["GATEWAY_JWT_SECRET"] == "example-jwt" and "PATH" in env
    assert env["CONTROL_PLANE_URL"] == "http://console.example.com"
    assert tokens == ["example-token"]
