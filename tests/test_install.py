"""Runs install.sh in an empty folder, with a stub in place of Docker."""
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
NAMES = ["SESSION_SECRET_KEY", "CONTROL_PLANE_TOKEN", "GATEWAY_JWT_SECRET", "POSTGRES_PASSWORD",
         "SETUP_TOKEN"]
OPTIONAL = ["PUBLIC_URL", "SETUP_REOPEN", "CONTROL_PLANE_EXPORT_TOKEN"]
# FAIL is the call that fails. OLD_VOLUME is what `docker volume ls` prints.
DOCKER = """#!/bin/sh
echo "$*" >> "$CALLS"
env >> "$CALLS.env"
case "$*" in "$FAIL"*) exit 1 ;; "volume ls"*) echo "$OLD_VOLUME" ;; esac
"""


@pytest.fixture(params=[s for s in ("sh", "dash") if shutil.which(s)])
def install(request, tmp_path):
    """Runs a copy of install.sh from another folder."""
    folder, stubs, elsewhere = tmp_path / "a clone", tmp_path / "bin", tmp_path / "elsewhere"
    for path in (folder, stubs, elsewhere):
        path.mkdir()
    shutil.copy(ROOT / "install.sh", folder)
    (stubs / "docker").write_text(DOCKER)
    (stubs / "docker").chmod(0o755)

    def run(*args, **env):
        return subprocess.run(
            [request.param, str(folder / "install.sh"), *args], cwd=elsewhere, text=True,
            capture_output=True, timeout=30,
            env={**os.environ, "PATH": f"{stubs}:{os.environ['PATH']}", "FAIL": "none",
                 "OLD_VOLUME": "", "CALLS": str(tmp_path / "calls"), **env})
    run.env_file = folder / ".env"
    run.calls = lambda: (tmp_path / "calls").read_text()
    return run


def values(install) -> dict[str, str]:
    return dict(line.split("=", 1) for line in install.env_file.read_text().splitlines()
                if not line.startswith("#"))


def test_env_only_makes_random_values_and_shows_only_the_setup_code(install):
    r = install("--env-only")
    assert r.returncode == 0, r.stderr
    assert stat.S_IMODE(install.env_file.stat().st_mode) == 0o600
    made = values(install)
    assert list(made) == NAMES
    assert all(re.fullmatch(r"[A-Za-z0-9_-]{32,}", v) for v in made.values())
    assert len(set(made.values())) == len(NAMES)
    assert made.pop("SETUP_TOKEN") in r.stdout
    assert not [name for name, v in made.items() if v in r.stdout + r.stderr]
    assert [p.name for p in install.env_file.parent.iterdir() if p.name.startswith(".env")] == [
        ".env"]


def test_a_second_run_changes_nothing(install):
    install("--env-only")
    before = install.env_file.read_bytes()
    r = install("--env-only")
    assert r.returncode == 0
    assert install.env_file.read_bytes() == before
    assert values(install)["SETUP_TOKEN"] in r.stdout


@pytest.mark.parametrize("line", ["", "GATEWAY_JWT_SECRET=\n"])
def test_a_file_without_a_value_is_named_and_left_alone(install, line):
    text = "".join(f"{n}=example-{n}\n" for n in NAMES if n != "GATEWAY_JWT_SECRET") + line
    install.env_file.write_text(text)
    r = install()
    assert r.returncode == 1
    assert "GATEWAY_JWT_SECRET" in r.stderr
    assert "example-" not in r.stdout + r.stderr
    assert install.env_file.read_text() == text


def test_it_starts_the_stack_and_says_where_to_go(install):
    r = install(SETUP_TOKEN="from-the-shell-0000", PUBLIC_URL="https://other.example.com")
    assert r.returncode == 0, r.stderr
    assert "compose up -d --build --wait" in install.calls()
    assert not [v for v in values(install).values() if v in install.calls()]
    assert "http://localhost:8090" in r.stdout and "http://localhost:8091" in r.stdout
    assert values(install)["SETUP_TOKEN"] in r.stdout
    # Compose would prefer these to the file.
    assert "from-the-shell-0000" not in r.stdout and "other.example.com" not in r.stdout


def test_no_variable_of_the_shell_replaces_one_from_the_file(install, tmp_path):
    r = install(**dict.fromkeys([*NAMES, *OPTIONAL], "from-the-shell-0000"))
    assert r.returncode == 0, r.stderr
    seen = (tmp_path / "calls.env").read_text()
    assert "OLD_VOLUME=" in seen and "from-the-shell-0000" not in seen


def test_it_shows_the_last_address_from_the_file_as_compose_does(install):
    install("--env-only")
    with install.env_file.open("a") as f:
        f.write("PUBLIC_URL=https://old.example.com\n")
        f.write('PUBLIC_URL="https://lockkeep.example.com"\n')
    out = install().stdout
    assert "https://lockkeep.example.com\n" in out
    assert "old.example.com" not in out and "http://localhost:8090" not in out


@pytest.mark.parametrize("fail, advice", [
    ("compose version", "docs.docker.com"), ("info", "Start Docker"),
    ("compose up", "docker compose logs")])
def test_a_failure_says_what_to_do_and_the_next_run_works(install, fail, advice):
    r = install(FAIL=fail)
    assert r.returncode == 1
    assert advice in r.stderr and "./install.sh" in r.stderr
    assert install().returncode == 0


def test_a_database_without_its_password_stops_the_start(install):
    r = install(OLD_VOLUME="lockkeep_postgres")
    assert r.returncode == 1
    assert "earlier install" in r.stderr
    assert not install.env_file.exists()
    install("--env-only")
    assert install(OLD_VOLUME="lockkeep_postgres").returncode == 0


def test_it_looks_for_the_volume_that_compose_makes(install):
    install()
    compose = yaml.safe_load((ROOT / "compose.yaml").read_text())
    assert not compose["volumes"]["postgres"]   # its own name would replace this
    assert f"volume ls -q -f name=^{compose['name']}_postgres$" in install.calls()


def test_a_failed_look_at_the_volumes_stops_the_start(install):
    r = install(FAIL="volume ls")
    assert r.returncode == 1
    assert "volumes" in r.stderr and "./install.sh" in r.stderr
    assert not install.env_file.exists() and "compose up" not in install.calls()


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads any file")
def test_a_file_of_another_user_is_not_called_empty(install):
    install("--env-only")
    install.env_file.chmod(0)
    r = install()
    assert r.returncode == 1
    assert "You can't read the file .env. Run this as the user who created it." in r.stderr
    assert "compose up" not in install.calls()


def test_an_unknown_argument_starts_nothing(install):
    assert install("--help").returncode == 2
    assert not install.env_file.exists()


def test_compose_file_is_closed_to_the_network_and_needs_every_secret():
    text = (ROOT / "compose.yaml").read_text()
    services = yaml.safe_load(text)["services"]
    ports = {name: s["ports"] for name, s in services.items() if "ports" in s}
    assert ports == {"console": ["127.0.0.1:8090:8080"], "gateway": ["127.0.0.1:8091:8080"]}
    references = re.findall(r"\$\{(\w+)(.*?)\}", text)
    assert {name for name, _ in references} == {*NAMES, *OPTIONAL}
    assert all(rest.startswith(":?") for name, rest in references if name in NAMES)
    assert services["console"]["environment"]["SETUP_REOPEN"] == "${SETUP_REOPEN:-}"
    assert services["console"]["environment"]["CONTROL_PLANE_EXPORT_TOKEN"] == (
        "${CONTROL_PLANE_EXPORT_TOKEN:-}")
    assert "CLAUDE_GATEWAY_ALLOW" not in text


def test_the_console_and_the_gateway_share_the_keys_and_find_each_other():
    services = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]
    console, gateway = services["console"], services["gateway"]
    assert console["environment"]["SECRETS_DIR"] == "/secrets"
    assert "secrets:/secrets" in console["volumes"]
    assert "secrets:/secrets:ro" in gateway["volumes"]     # only the console writes there
    assert console["environment"]["GATEWAY_BASE_URL"] == "http://gateway:8080"
    # A new name after a restart would have to wait until the old claim is stale.
    assert gateway["environment"]["POD_NAME"] == "gateway"


def test_the_gateway_can_read_the_folder_for_keys_and_others_can_not():
    made = re.search(r"^RUN install -d (.*) /secrets$", (ROOT / "Dockerfile").read_text(), re.M)
    assert made[1].split() == ["-o", "10001", "-g", "1000", "-m", "2750"]


def test_the_checks_need_no_recent_docker_and_no_log_grows_for_good():
    services = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]
    checks = {name: s["healthcheck"] for name, s in services.items() if "healthcheck" in s}
    assert set(checks) == {"postgres", "console"}
    # `start_interval` needs Docker Engine 25.
    assert {(c["interval"], c["start_period"]) for c in checks.values()} == {("5s", "60s")}
    assert not [name for name, c in checks.items() if "start_interval" in c]
    for service in services.values():
        assert service["logging"]["driver"] == "json-file"
        assert {"max-size", "max-file"} <= set(service["logging"]["options"])


def test_a_stop_leaves_the_gateway_time_for_open_requests():
    """Docker kills a container after 10 seconds. The supervisor gives the gateway 30."""
    gateway = yaml.safe_load((ROOT / "compose.yaml").read_text())["services"]["gateway"]
    assert gateway["stop_grace_period"] == "35s"
