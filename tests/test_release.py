"""One version everywhere, and what the workflows may build, push and run."""
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[1]
VERSION: str = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
FILES = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
WORKFLOWS = {file.name: yaml.safe_load(file.read_text()) for file in FILES}
JOBS = {(name, job): body for name, workflow in WORKFLOWS.items()
        for job, body in workflow["jobs"].items()}


def triggers(name: str) -> dict:
    """What starts a workflow. YAML 1.1 reads the key `on` as true."""
    return WORKFLOWS[name][True]


def test_uv_lock_has_the_same_version():
    packages = tomllib.loads((ROOT / "uv.lock").read_text())["package"]
    assert [p["version"] for p in packages if p["name"] == "lockkeep"] == [VERSION]


def test_the_release_starts_only_from_a_version_tag():
    assert triggers("release.yml") == {"push": {"tags": ["v*"]}}


def test_a_version_tag_runs_the_checks_once_and_every_other_tag_too():
    # A filter for branches alone would leave out every tag.
    assert triggers("checks.yml")["push"] == {"branches": ["**"], "tags-ignore": ["v*"]}
    assert JOBS["release.yml", "checks"]["uses"] == "./.github/workflows/checks.yml"
    # checks.yml sees this workflow's name, so the same group here would cancel the release.
    assert "concurrency" not in WORKFLOWS["release.yml"]


def test_a_release_needs_the_private_rules():
    """Without either line, the check would pass with a notice that it skipped them."""
    assert JOBS["release.yml", "checks"]["secrets"] == {
        "PRIVATE_LEAK_RULES": "${{ secrets.PRIVATE_LEAK_RULES }}"}
    required = [step["env"]["REQUIRED"] for step in JOBS["checks.yml", "leaks"]["steps"]
                if "REQUIRED" in step.get("env", {})]
    assert len(required) == 1 and "startsWith(github.ref, 'refs/tags/v')" in required[0]


def test_the_image_does_not_hold_the_push_event():
    """buildx adds it to the build record by default, with the address of who pushed the tag."""
    options = [step["with"]["driver-opts"] for step in JOBS["release.yml", "image"]["steps"]
               if "setup-buildx-action" in step.get("uses", "")]
    assert options == ["provenance-add-gha=false"]


def test_nothing_is_pushed_before_the_checks():
    assert set(JOBS["release.yml", "image"]["needs"]) == {"version", "checks"}
    assert JOBS["release.yml", "release"]["needs"] == "image"
    # Either key would let a job run, or pass, after a failure.
    assert not [job for job, body in JOBS.items() for part in [body, *body.get("steps", [])]
                if {"if", "continue-on-error"} & part.keys()]


def test_only_two_jobs_can_write():
    # Without a top-level entry, a job gets what the repository's settings say.
    assert {str(w.get("permissions")) for w in WORKFLOWS.values()} == {"{'contents': 'read'}"}
    assert {job: body["permissions"] for job, body in JOBS.items() if "permissions" in body} == {
        ("release.yml", "image"): {"contents": "read", "packages": "write"},
        ("release.yml", "release"): {"contents": "write"}}


def test_no_workflow_builds_the_gateway():
    """That image holds a program that nobody else may publish."""
    builds = {job: yaml.safe_dump(body) for job, body in JOBS.items()
              if "docker" in yaml.safe_dump(body)}
    assert builds.keys() == {("checks.yml", "image"), ("release.yml", "image")}
    # `compose` and `bake` build it without its name in the workflow.
    assert not [job for job, text in builds.items() if re.search("gateway|compose|bake", text)]


def test_every_action_is_pinned():
    uses = [line.strip() for file in FILES for line in file.read_text().splitlines()
            if re.match(r"\s*(- )?uses:", line)]
    assert uses
    assert [line for line in uses if not re.search(
        r"uses: (\./\S+|[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+)$", line)] == []


def test_no_script_holds_an_expression():
    """GitHub puts its value into the script as code. A value belongs in `env`."""
    assert [job for job, body in JOBS.items() for step in body.get("steps", [])
            if "${{" in step.get("run", "")] == []


@pytest.fixture
def clone(tmp_path):
    """A clone whose main has the version 0.1.0rc1."""
    def git(*args):
        subprocess.run(["git", "-c", "user.name=Example", "-c", "user.email=me@example.com",
                        "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)
    origin, copy = tmp_path / "origin", tmp_path / "copy"
    git("init", "-q", "-b", "main", str(origin))
    (origin / "pyproject.toml").write_text('[project]\nversion = "0.1.0rc1"\n')
    git("-C", str(origin), "add", ".")
    git("-C", str(origin), "commit", "-qm", "start")
    git("clone", "-q", str(origin), str(copy))
    return lambda *args: git("-C", str(copy), *args), copy


def check_tag(copy: Path, tag: str) -> tuple[int, str, str]:
    """Run the script of the job `version` as GitHub does."""
    step = JOBS["release.yml", "version"]["steps"][-1]
    output = copy.parent / "output"
    output.touch()
    sha = subprocess.run(["git", "-C", copy, "rev-parse", "HEAD"], check=True,
                         capture_output=True, text=True).stdout.strip()
    run = subprocess.run(
        ["bash", "-e", "-c", step["run"]], cwd=copy, capture_output=True, text=True, timeout=60,
        env={"PATH": f"{Path(sys.executable).parent}:{os.environ['PATH']}", "TAG": tag,
             "OWNER": "Example-Org", "GITHUB_SHA": sha, "GITHUB_OUTPUT": str(output)})
    return run.returncode, run.stdout, output.read_text()


def test_a_right_tag_names_the_image(clone):
    status, _, output = check_tag(clone[1], "v0.1.0rc1")
    assert (status, output) == (0, "image=ghcr.io/example-org/lockkeep:0.1.0rc1\n")


@pytest.mark.parametrize("tag", ["v0.1.0", "0.1.0rc1", "v0.1.0rc1-2"])
def test_a_wrong_tag_stops_the_release(clone, tag):
    status, log, output = check_tag(clone[1], tag)
    assert (status, output) == (1, "")
    assert re.findall(r"v?0\.1\.0[\w-]*", log) == [tag, "0.1.0rc1"]


def test_a_commit_outside_main_stops_the_release(clone):
    git, copy = clone
    git("commit", "-qm", "not merged", "--allow-empty")
    status, log, output = check_tag(copy, "v0.1.0rc1")
    assert (status, output) == (1, "")
    assert "main" in log


def run_with_gh(tmp_path, job: str, step: int, tag: str, status: int = 0) -> tuple[int, str]:
    """Run a script with a `gh` that only prints its arguments."""
    gh = tmp_path / "gh"
    gh.write_text(f'#!/bin/sh\necho "$@"\nexit {status}\n')
    gh.chmod(0o755)
    run = subprocess.run(
        ["bash", "-e", "-c", JOBS["release.yml", job]["steps"][step]["run"]],
        capture_output=True, text=True, timeout=60,
        env={"PATH": f"{tmp_path}:{os.environ['PATH']}", "TAG": tag,
             "GITHUB_REPOSITORY": "example/lockkeep"})
    return run.returncode, run.stdout


@pytest.mark.parametrize("tag,early", [
    ("v0.1.0", False), ("v0.1.0rc1", True), ("v0.2.0b1", True), ("v0.1.0.dev1", True)])
def test_only_a_final_version_is_a_full_release(tmp_path, tag, early):
    status, call = run_with_gh(tmp_path, "release", -1, tag)
    assert status == 0 and call.startswith(f"release create {tag} ")
    assert ("--prerelease" in call) == early


def test_a_finished_release_is_not_built_again(tmp_path):
    assert run_with_gh(tmp_path, "version", 0, "v0.1.0", status=1)[0] == 0
    assert run_with_gh(tmp_path, "version", 0, "v0.1.0", status=0)[0] == 1
