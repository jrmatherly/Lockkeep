"""Runs scripts/export-job.sh the way a scheduled job does: against a running console
(uvicorn subprocess on a free port, the cp_test store) and a bare git repo on disk. Needs
git and sh on PATH plus wget or curl (the script picks whichever exists: alpine/git ships
BusyBox wget, macOS ships curl). The ssh leg (SSH_KEY_PATH / KNOWN_HOSTS_PATH) is NOT
covered here -- a file:// remote needs no transport."""

import asyncio
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import psycopg
import pytest

from app.control_plane.model import attach_policy, import_gateway_yaml, render_gateway_yaml
from app.control_plane.store import Store
from tests.conftest import TEST_DB, requires_db
from tests.test_policy_merge import policy_with_lane
from tests.test_policy_model import FIXTURE

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "export-job.sh"
EXPORT_TOKEN = "test-export-token-32-bytes-minimum-0000"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _promote(s: Store, vid: int) -> None:
    await s.submit_candidate(vid)
    await s.claim_candidate("p")
    await s.report_candidate(vid, "p", True, None)


def _seed_published(n: int) -> list[int]:
    async def go():
        s = await Store.open(TEST_DB)
        ids = []
        for i in range(1, n + 1):
            v = await s.create_version(
                {"gateway": {"listen": {"public_url": f"https://v{i}"}}},
                f"listen:\n  public_url: https://v{i}\n", f"sha-{i}", "oidc:tester", f"note {i}")
            await _promote(s, v["id"])
            ids.append(v["id"])
        await s.close()
        return ids
    return asyncio.run(go())


def _bare(tmp_path: Path) -> Path:
    bare = tmp_path / "config.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(bare)], check=True)
    return bare


@pytest.fixture
def console(truncate_db):
    port = _free_port()
    env = {**os.environ, "CONTROL_PLANE_DATABASE_URL": TEST_DB,
           "CONTROL_PLANE_TOKEN": "test-supervisor-token",
           "CONTROL_PLANE_EXPORT_TOKEN": EXPORT_TOKEN}
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(port)],
        cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(url + "/healthz", timeout=1)
                break
            except Exception:
                time.sleep(0.1)
        else:
            raise AssertionError("console did not start")
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def _run(url: str, bare: Path, work: Path) -> subprocess.CompletedProcess:
    env = {**os.environ, "CONSOLE_URL": url, "EXPORT_TOKEN": EXPORT_TOKEN,
           "REPO_URL": str(bare), "WORK_DIR": str(work),
           # Git then compares only size and time, as it in effect does on ext4, where a new file
           # can get the inode of the one it replaces. Every exported file has the same time.
           "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.checkStat",
           "GIT_CONFIG_VALUE_0": "minimal"}
    return subprocess.run(["sh", str(SCRIPT)], env=env, text=True, capture_output=True)


def _git(bare: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(bare), *args], check=True, text=True,
                          capture_output=True).stdout


@requires_db
@pytest.mark.skipif(not shutil.which("git"), reason="git not on PATH")
def test_export_job_pushes_one_commit_and_tag_per_published_version(console, tmp_path):
    bare = tmp_path / "config.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(bare)], check=True)
    ids = _seed_published(2)
    r = _run(console, bare, tmp_path / "work")
    assert r.returncode == 0, r.stderr
    assert "export: 2 new version(s) pushed" in r.stdout
    assert _git(bare, "tag", "--sort=v:refname").split() == [f"v{ids[0]}", f"v{ids[1]}"]
    assert _git(bare, "show", f"v{ids[1]}:gateway.yaml") == "listen:\n  public_url: https://v2\n"
    assert _git(bare, "log", "--format=%s", "main").split("\n")[:2] == [
        f"config v{ids[1]}", f"config v{ids[0]}"]
    # idempotent: the tag set is the cursor
    r2 = _run(console, bare, tmp_path / "work2")
    assert r2.returncode == 0 and "export: 0 new version(s) pushed" in r2.stdout


@requires_db
@pytest.mark.skipif(not shutil.which("git"), reason="git not on PATH")
def test_export_job_refuses_a_reused_id_with_different_content(console, tmp_path):
    bare = tmp_path / "config.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(bare)], check=True)
    _seed_published(1)
    assert _run(console, bare, tmp_path / "work").returncode == 0
    # Simulate a PITR rewind: the same id comes back with other content.
    with psycopg.connect(TEST_DB, autocommit=True) as conn:
        conn.execute("UPDATE control_plane.config_versions SET rendered_sha='sha-rewound'")
    r = _run(console, bare, tmp_path / "work2")
    assert r.returncode != 0 and "rendered_sha mismatch" in r.stderr


@requires_db
def test_export_job_fails_loudly_when_the_remote_is_unreachable(console, tmp_path):
    r = _run(console, tmp_path / "does-not-exist.git", tmp_path / "work")
    assert r.returncode != 0 and "does-not-exist" in r.stderr


@requires_db
def test_export_job_picks_up_a_lower_id_published_later(console, tmp_path):
    """The tag set is the cursor precisely because ids are draft order, not publish order."""
    bare = _bare(tmp_path)

    async def two_drafts_publish_second():
        s = await Store.open(TEST_DB)
        a = (await s.create_version({"gateway": {"listen": {}}}, "a: 1\n", "sha-a",
                                    "oidc:tester", "a"))["id"]
        b = (await s.create_version({"gateway": {"listen": {}}}, "b: 2\n", "sha-b",
                                    "oidc:tester", "b"))["id"]
        await _promote(s, b)
        await s.close()
        return a

    a = asyncio.run(two_drafts_publish_second())
    r = _run(console, bare, tmp_path / "work")
    assert r.returncode == 0 and "export: 1 new version(s) pushed" in r.stdout
    assert _git(bare, "tag").split() == ["v2"]

    async def publish_first():
        s = await Store.open(TEST_DB)
        await _promote(s, a)
        await s.close()

    asyncio.run(publish_first())
    r = _run(console, bare, tmp_path / "work2")
    assert r.returncode == 0 and "export: 1 new version(s) pushed" in r.stdout
    assert _git(bare, "tag", "--sort=v:refname").split() == ["v1", "v2"]
    assert _git(bare, "log", "--format=%s", "main").split("\n")[:2] == ["config v1", "config v2"]


@requires_db
def test_export_job_replaces_the_tree_including_the_policy_fragments(console, tmp_path):
    bare = _bare(tmp_path)

    async def with_then_without_policy():
        s = await Store.open(TEST_DB)
        doc = attach_policy(import_gateway_yaml(FIXTURE.read_text()), policy_with_lane())
        text = render_gateway_yaml(doc)
        v1 = (await s.create_version(doc, text, "sha-p", "oidc:tester", "with policy"))["id"]
        await _promote(s, v1)
        v2 = (await s.create_version({"gateway": {"listen": {}}}, "listen: {}\n", "sha-n",
                                     "oidc:tester", "no policy"))["id"]
        await _promote(s, v2)
        await s.close()

    asyncio.run(with_then_without_policy())
    r = _run(console, bare, tmp_path / "work")
    assert r.returncode == 0, r.stderr
    tree1 = _git(bare, "ls-tree", "-r", "--name-only", "v1").split()
    tree2 = _git(bare, "ls-tree", "-r", "--name-only", "v2").split()
    assert "client-policies/claude-code/managed-settings.d/30-mcp.json" in tree1
    assert not [p for p in tree2 if p.startswith("client-policies/")]
    assert tree2 == ["gateway.yaml", "version.json"]


@requires_db
def test_export_job_fails_loudly_on_a_bad_token(console, tmp_path):
    env = {**os.environ, "CONSOLE_URL": console, "EXPORT_TOKEN": "wrong-token",
           "REPO_URL": str(_bare(tmp_path)), "WORK_DIR": str(tmp_path / "work")}
    r = subprocess.run(["sh", str(SCRIPT)], env=env, text=True, capture_output=True)
    assert r.returncode != 0 and r.stderr.strip()
    assert "0 new version(s)" not in r.stdout
