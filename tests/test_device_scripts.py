"""The scripts for Windows, run by Windows PowerShell 5.1 against the real registry. They change
the policies of the computer, so they run only where LOCKKEEP_TEST_REGISTRY is 1, as in CI."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from app.control_plane.device_files import device_files

if os.environ.get("LOCKKEEP_TEST_REGISTRY") != "1":
    pytest.skip("set LOCKKEEP_TEST_REGISTRY=1 on a Windows computer that may lose its Claude "
                "policies", allow_module_level=True)

import winreg  # noqa: E402  (only Windows has it)

CODE, DESKTOP = r"SOFTWARE\Policies\ClaudeCode", r"SOFTWARE\Policies\Claude"
LOCKKEEP = r"SOFTWARE\Lockkeep"
RECORD = LOCKKEEP + r"\Device"
POLICY_FOLDER = Path(os.environ["ProgramFiles"], "ClaudeCode")
URL, NEW_URL = "https://gateway.example.com", "https://new.example.com"


def doc(url):
    """Not the one in test_device_files.py: its imports don't work on Windows."""
    return {"gateway": {"listen": {"public_url": url}}, "site": {"organization": {
        "display_name": "Example", "short_name": "Example", "dns_prefix": "com.example"}}}


def code_doc(url):
    """What `gateway_only` needs: Claude Code settings that also reach Claude Desktop."""
    d = doc(url)
    d["gateway"]["managed"] = {"policies": [
        {"match": {}, "code": {"permissions": {}}, "desktop": {}}]}
    return d


def delete_key(path):
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            children = [winreg.EnumKey(key, i) for i in range(winreg.QueryInfoKey(key)[0])]
    except FileNotFoundError:
        return
    for child in children:
        delete_key(rf"{path}\{child}")
    winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, path)


def values(path) -> dict:
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
            found = [winreg.EnumValue(key, i) for i in range(winreg.QueryInfoKey(key)[1])]
    except FileNotFoundError:
        return {}
    return {name: (value, kind) for name, value, kind in found}


def everything() -> dict:
    return {path: values(path) for path in (CODE, DESKTOP, RECORD)}


def write(path, name, value, kind=winreg.REG_SZ):
    with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
        winreg.SetValueEx(key, name, 0, kind, value)


def clean():
    for path in (LOCKKEEP, CODE, DESKTOP):
        delete_key(path)
    shutil.rmtree(POLICY_FOLDER, ignore_errors=True)


@pytest.fixture(autouse=True)
def _clean_computer():
    clean()
    yield
    clean()


@pytest.fixture
def run(tmp_path):
    def go(name, url=URL, system="System32", gateway_only=False):
        script = tmp_path / f"{name}.ps1"
        files = device_files(code_doc(url), gateway_only=gateway_only)
        script.write_bytes(files[f"windows/{name}.ps1"])
        shell = Path(os.environ["SystemRoot"], system, r"WindowsPowerShell\v1.0\powershell.exe")
        return subprocess.run(
            [shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script],
            capture_output=True, text=True, timeout=60)
    return go


def passes(result) -> bool:
    assert result.returncode == 0, result.stdout + result.stderr
    return True


def refused(result) -> str:
    """The error without its spaces, because PowerShell breaks the lines anywhere."""
    assert result.returncode != 0, result.stdout
    return "".join(result.stderr.split())


def test_a_fresh_device(run):
    assert run("Detect").returncode == 1
    assert passes(run("Set")) and passes(run("Detect"))
    settings, kind = values(CODE)["Settings"]
    assert json.loads(settings) == {
        "forceLoginMethod": "gateway", "forceLoginGatewayUrl": URL,
        "parentSettingsBehavior": "merge", "wslInheritsWindowsSettings": True}
    assert kind == winreg.REG_SZ
    assert values(DESKTOP) == {"bootstrapUrl": (URL + "/user/bootstrap", winreg.REG_SZ)}


def test_a_second_run_changes_nothing(run):
    assert passes(run("Set"))
    before = everything()
    assert passes(run("Set"))
    assert everything() == before


def test_a_new_address_replaces_our_own_values(run):
    assert passes(run("Set"))
    for path in (DESKTOP, RECORD):
        write(path, "deploymentMode", "3p")
    assert run("Detect").returncode == run("Detect", NEW_URL).returncode == 1
    assert passes(run("Set", NEW_URL)) and passes(run("Detect", NEW_URL))
    assert json.loads(values(CODE)["Settings"][0])["forceLoginGatewayUrl"] == NEW_URL
    assert values(DESKTOP) == {"bootstrapUrl": (NEW_URL + "/user/bootstrap", winreg.REG_SZ)}
    assert set(values(RECORD)) == {"Settings", "bootstrapUrl"}


def test_an_address_is_only_text(run):
    url = URL + "/o'x$(exit)`\";exit"
    assert passes(run("Set", url)) and passes(run("Detect", url))
    assert json.loads(values(CODE)["Settings"][0])["forceLoginGatewayUrl"] == url


@pytest.mark.parametrize("path, name", [(CODE, "Settings"), (DESKTOP, "bootstrapUrl")])
def test_another_owners_policy_stays(run, path, name):
    write(path, name, "https://other.example.com")
    before = everything()
    error = refused(run("Set"))
    assert everything() == before and before[RECORD] == {}
    assert rf"HKLM:\{path}alreadyhasavalue{name}" in error and "other.example.com" not in error


def test_a_value_changed_after_us_is_found_and_stays(run):
    assert passes(run("Set"))
    write(DESKTOP, "bootstrapUrl", "https://other.example.com")
    before = everything()
    assert run("Detect").returncode == 1
    refused(run("Set"))
    assert everything() == before


def test_a_deleted_value_is_repaired(run):
    assert passes(run("Set"))
    before = everything()
    delete_key(DESKTOP)
    assert run("Detect").returncode == 1
    assert passes(run("Set")) and everything() == before


def test_a_blank_value_counts_as_none(run):
    write(DESKTOP, "bootstrapUrl", " ")
    assert passes(run("Set")) and passes(run("Detect"))


@pytest.mark.parametrize("name", ["bootstrapOidc", "inferenceProvider",
                                  "inferenceGatewayBaseUrl"])
def test_another_desktop_policy_stays(run, name):
    write(DESKTOP, name, "other-value")
    before = everything()
    error = refused(run("Set"))
    assert everything() == before and before[RECORD] == {}
    assert f"ClaudeDesktopalreadyhasapolicy({name})" in error and "other-value" not in error


@pytest.mark.parametrize("name", ["managed-settings.json", "managed-settings.d"])
def test_a_policy_file_for_claude_code_stays(run, name):
    POLICY_FOLDER.mkdir()
    path = POLICY_FOLDER / name
    path.mkdir() if name.endswith(".d") else path.write_text("{}")
    error = refused(run("Set"))
    assert path.exists() and everything() == {CODE: {}, DESKTOP: {}, RECORD: {}}
    assert f"ClaudeCodealreadyhasapolicyin{''.join(str(path).split())}" in error


def test_a_neighbor_value_survives(run):
    write(DESKTOP, "disableAutoUpdates", 1, winreg.REG_DWORD)
    for name in ("releaseChannel", "disableDeploymentModeChooser"):
        write(DESKTOP, name, "example")
    for script in ("Set", "Remove"):
        assert passes(run(script))
        found = values(DESKTOP)
        assert found["disableAutoUpdates"] == (1, winreg.REG_DWORD)
        assert {"releaseChannel", "disableDeploymentModeChooser"} < set(found)


def test_another_owners_mode_stays(run):
    write(DESKTOP, "deploymentMode", "1p")
    for script in ("Set", "Remove"):
        result = run(script)
        assert passes(result)
        assert values(DESKTOP)["deploymentMode"] == ("1p", winreg.REG_SZ)
        assert ("Claude Desktop ignores it" in result.stdout) == (script == "Set")


def test_only_this_gateway_can_be_set_and_taken_back(run):
    assert passes(run("Set", gateway_only=True)) and passes(run("Detect", gateway_only=True))
    assert values(DESKTOP)["deploymentMode"] == ("3p", winreg.REG_SZ)
    assert json.loads(values(CODE)["Settings"][0])["allowedProviders"] == ["gateway"]
    assert run("Detect").returncode == 1
    assert passes(run("Set")) and passes(run("Detect"))
    assert set(values(DESKTOP)) == {"bootstrapUrl"}
    assert "allowedProviders" not in json.loads(values(CODE)["Settings"][0])


def test_another_owners_mode_stops_only_this_gateway(run):
    write(DESKTOP, "deploymentMode", "1p")
    before = everything()
    error = refused(run("Set", gateway_only=True))
    assert everything() == before and before[RECORD] == {}
    assert rf"HKLM:\{DESKTOP}alreadyhasavaluedeploymentMode" in error


def test_remove_takes_only_this_gateway_away(run):
    assert passes(run("Set", gateway_only=True)) and passes(run("Remove"))
    assert everything() == {CODE: {}, DESKTOP: {}, RECORD: {}}


def test_a_run_that_stopped_can_start_again(run):
    assert passes(run("Set"))
    before = everything()
    delete_key(RECORD)
    assert run("Detect").returncode == 1
    assert passes(run("Set")) and passes(run("Detect"))
    assert everything() == before


def test_remove_takes_only_what_we_wrote(run):
    assert passes(run("Set"))
    write(CODE, "Settings", "{}")
    result = run("Remove")
    assert passes(result) and result.stdout.strip().endswith("Set.ps1 did not write it: Settings")
    assert everything() == {CODE: {"Settings": ("{}", winreg.REG_SZ)}, DESKTOP: {}, RECORD: {}}


def test_remove_when_our_value_is_gone(run):
    assert passes(run("Set"))
    delete_key(DESKTOP)
    result = run("Remove")
    assert passes(result) and "are removed" in result.stdout
    assert everything() == {CODE: {}, DESKTOP: {}, RECORD: {}}


def test_32_bit_powershell_is_refused(run):
    assert "64-bitPowerShell" in refused(run("Set", system="SysWOW64"))
    assert everything() == {CODE: {}, DESKTOP: {}, RECORD: {}}
