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

    def run(ask):
        monkeypatch.setattr(gatecheck, "ask", ask)
        return gatecheck.check("Team", {"config": "", "asks": [
            {"who": "lab", "expected": {"code": {"sandbox": sandbox}, "desktop": {}}}]}, "i", 0)
    return lambda hosts: run(hosts if callable(hosts) else lambda port, path, person: (
        {"settings": {"sandbox": sandbox}} if path == "/managed/settings"
        else {"coworkEgressAllowedHosts": hosts}))


@pytest.mark.parametrize("hosts, code, line", [
    (["example.com"], 0, "same      Team: lab"),
    (["example.org"], 1, "DIFFERENT Team: lab: desktop.coworkEgressAllowedHosts"),
])
def test_the_allowed_websites_come_from_the_sandbox(check, hosts, code, line):
    assert check(hosts) == (code, [line])


@pytest.mark.parametrize("error", [urllib.error.URLError("refused"), ConnectionResetError(),
                                   TimeoutError()])
def test_a_gateway_that_stops_answering_is_no_difference(check, error):
    def ask(port, path, person):
        raise error
    code, lines = check(ask)
    assert code == 2 and lines[-1].startswith("NO ANSWER Team")
