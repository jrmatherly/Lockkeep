"""Runs the Dockerfile's own fetch-and-verify script with stub tools, no Docker needed."""
import json
import os
import re
import subprocess
from pathlib import Path

import pytest

DOCKERFILE = Path(__file__).parent.parent / "gateway" / "Dockerfile"
FINGERPRINT = "F" * 40
OTHER = "0" * 40
STUBS = {
    "curl": '''case "$*" in *"$FAIL_CURL") exit 22 ;; esac
case "$*" in *.asc) echo key ;; *manifest.json) echo "$MANIFEST" > manifest.json ;;
*manifest.json.sig) echo sig > manifest.json.sig ;; *) echo binary > claude ;; esac''',
    # A signing subkey has its own fingerprint, third; the primary key's is last.
    # KEY_STATE stands for what gpg says about the key. It exits with 0 for each of them.
    "gpg": '''case "$*" in *--verify*) case "$*" in *"--status-fd 3 "*)
echo "[GNUPG:] $KEY_STATE" >&3
echo "[GNUPG:] VALIDSIG $OTHER 2026-01-01 0 0 4 0 1 10 00 $SIGNER" >&3 ;; esac
exit "$VERIFY_EXIT" ;; *--fingerprint*) echo "fpr:::::::::$SERVED_KEY:" ;;
*) cat > /dev/null ;; esac''',
    "gpgconf": "exit 1",
    "sha256sum": 'echo "$SHA256  $1"; exit "$SHA256_EXIT"',
    "python3": 'echo abc123; exit "$PYTHON_EXIT"',
}


def run_fetch(tmp_path, **fault):
    text = DOCKERFILE.read_text()
    shell = json.loads(re.search(r"^SHELL (\[.*\])$", text, re.M)[1])
    script = re.search(r"^RUN (REPO=(?:.*\\\n)+.*)$", text, re.M)[1].replace("\\\n", "")
    stubs, out = tmp_path / "bin", tmp_path / "out"
    stubs.mkdir()
    out.mkdir()
    for name, body in STUBS.items():
        (stubs / name).write_text(f"#!/bin/sh\n{body}\n")
        (stubs / name).chmod(0o755)
    return subprocess.run(
        [*shell, script.replace("/tmp/", f"{tmp_path}/")], cwd=out,
        capture_output=True, text=True, timeout=60,
        env={"PATH": f"{stubs}:{os.environ['PATH']}", "TMPDIR": str(tmp_path),
             "TARGETARCH": "amd64", "CLAUDE_VERSION": "1.2.3",
             "CLAUDE_GPG_FINGERPRINT": FINGERPRINT, "SERVED_KEY": FINGERPRINT,
             "SIGNER": FINGERPRINT, "KEY_STATE": "GOODSIG 0 x", "OTHER": OTHER,
             "VERIFY_EXIT": "0", "FAIL_CURL": "nothing",
             "PYTHON_EXIT": "0", "SHA256": "abc123", "SHA256_EXIT": "0", "MANIFEST": "{}",
             **fault})


@pytest.mark.parametrize("state", ["GOODSIG 0 x", "EXPKEYSIG 0 x"])
def test_a_good_download_passes(tmp_path, state):
    r = run_fetch(tmp_path, KEY_STATE=state)
    assert r.returncode == 0, r.stderr
    assert "OK: signature verified" in r.stdout


@pytest.mark.parametrize("fault", [
    {"VERIFY_EXIT": "1"}, {"SERVED_KEY": OTHER}, {"SIGNER": OTHER},
    {"KEY_STATE": "REVKEYSIG 0 x"}, {"KEY_STATE": "KEYREVOKED"}, {"PYTHON_EXIT": "1"},
    {"SHA256": "def456"}, {"SHA256_EXIT": "1"}, {"FAIL_CURL": "claude-code.asc"},
    {"FAIL_CURL": "manifest.json"}, {"FAIL_CURL": "manifest.json.sig"},
    {"FAIL_CURL": "linux-x64/claude"}], ids=str)
def test_a_failed_step_stops_the_build(tmp_path, fault):
    r = run_fetch(tmp_path, **fault)
    assert r.returncode != 0
    assert "OK: signature verified" not in r.stdout


def test_a_file_from_a_clone_with_a_strict_umask_is_readable():
    copied = re.findall(r"^COPY (?!.*--from=)(.*)$", DOCKERFILE.read_text(), re.M)
    assert copied and all("--chmod=0644 " in line for line in copied)
