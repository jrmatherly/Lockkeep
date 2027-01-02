"""The script that compares the real gateway with the config check, without a gateway."""
import importlib.util
import urllib.error
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts/tiers-gatecheck.py"
spec = importlib.util.spec_from_file_location("tiers_gatecheck", SCRIPT)
gatecheck = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gatecheck)


@pytest.fixture
def check(monkeypatch, tmp_path):
    """`check` for one person, with these answers of the gateway."""
    (tmp_path / ".out").mkdir()
    monkeypatch.setattr(gatecheck, "ROOT", tmp_path)
    monkeypatch.setattr(gatecheck, "docker", lambda *args: "listening")
    sandbox = {"network": {"allowedDomains": ["example.com"]}}

    def run(reaches, ask):
        monkeypatch.setattr(gatecheck, "ask", ask)
        return gatecheck.check("Team", {"config": "", "asks": [
            {"who": "lab", "expected": {"code": {"sandbox": sandbox}, "desktop": {}},
             "reaches_model": reaches}]}, "i", 0)
    return lambda hosts, message={"HTTP": 502}, reaches=True: run(
        reaches, hosts if callable(hosts) else lambda port, path, person, *_: {
            "/managed/settings": {"settings": {"sandbox": sandbox}}, "/v1/messages": message,
            "/user/bootstrap": {"coworkEgressAllowedHosts": hosts}}[path])


@pytest.mark.parametrize("hosts, code, line", [
    (["example.com"], 0, "same      Team: lab"),
    (["example.org"], 1, "DIFFERENT Team: lab: desktop.coworkEgressAllowedHosts"),
])
def test_the_allowed_websites_come_from_the_sandbox(check, hosts, code, line):
    assert check(hosts) == (code, [line])


def test_somebody_who_should_not_reach_a_model_and_does_is_a_difference(check):
    assert check(["example.com"], reaches=False) == (
        1, ["DIFFERENT Team: lab: who reaches a model"])


@pytest.mark.parametrize("answer, reaches", [
    ({"HTTP": 400, "text": "you aren't in a group that can use this gateway"}, False),
    ({"HTTP": 400, "text": "another error"}, None), ({"HTTP": 429, "text": ""}, None),
    ({"HTTP": 502, "text": ""}, True)])
def test_only_the_answer_about_groups_keeps_somebody_from_a_model(answer, reaches):
    assert gatecheck.reaches_model(answer) is reaches


def test_who_lost_their_group_is_asked_and_stopped_beside_a_looser_row():
    for name, start in gatecheck.starts().items():
        asks = {ask["who"]: ask["reaches_model"] for ask in start["asks"]}
        stopped = name.startswith(("Company", "Regulated"))
        assert asks["group taken out"] is asks["no groups"] is (not stopped)
        assert asks["no row"] is True


@pytest.mark.parametrize("message", [
    {"HTTP": 400, "text": "you aren't in a group that can use this gateway"},
    {"HTTP": 400, "text": "another error"}, {"HTTP": 429, "text": ""}])
def test_somebody_who_should_reach_a_model_and_does_not_is_a_difference(check, message):
    assert check(["example.com"], message) == (1, ["DIFFERENT Team: lab: who reaches a model"])


@pytest.mark.parametrize("error", [urllib.error.URLError("refused"), ConnectionResetError(),
                                   TimeoutError()])
def test_a_gateway_that_stops_answering_is_no_difference(check, error):
    def ask(port, path, person, message=None):
        raise error
    code, lines = check(ask)
    assert code == 2 and lines[-1].startswith("NO ANSWER Team")
