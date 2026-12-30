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
INSTALLED = re.search(r"--branch v(\S+)", (ROOT / "README.md").read_text())[1]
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


def test_kubernetes_runs_the_same_version():
    folder = ROOT / "kubernetes"
    [console] = yaml.safe_load((folder / "kustomization.yaml").read_text())["images"]
    assert console == {"name": "ghcr.io/jrmatherly/lockkeep", "newTag": VERSION}
    # Kustomize changes only an image with exactly this name.
    [image] = [container["image"] for doc in yaml.safe_load_all(
        (folder / "console.yaml").read_text()) if doc["kind"] == "Deployment"
        for container in doc["spec"]["template"]["spec"]["containers"]]
    assert image == console["name"]


@pytest.mark.parametrize("guide", ["README.md", "docs/setup.md", "docs/kubernetes.md"])
def test_the_guides_install_the_same_version(guide):
    clones = re.findall(r"git clone .*", (ROOT / guide).read_text())
    assert clones == [
        f"git clone --branch v{INSTALLED} https://github.com/jrmatherly/Lockkeep.git"]


def test_the_guides_install_a_final_version():
    """Everybody follows the guides on main, so a candidate leaves them at the version before.
    The tag of the version that it is for doesn't exist yet."""
    final = r"\d+\.\d+\.\d+"
    assert re.fullmatch(final, INSTALLED)
    target = re.match(final, VERSION)[0]
    assert (INSTALLED == target) == (VERSION == target)


def test_the_readme_names_this_version_and_does_not_warn_people_off():
    readme = (ROOT / "README.md").read_text()
    assert f"This is version {'.'.join(INSTALLED.split('.')[:2])}.**" in readme
    assert "isn't ready to use yet" not in readme


def test_the_release_starts_only_from_a_version_tag():
    assert triggers("release.yml") == {"push": {"tags": ["v*"]}}


def test_a_version_tag_runs_the_checks_once_and_every_other_tag_too():
    # A filter for branches alone would leave out every tag.
    assert triggers("checks.yml")["push"] == {"branches": ["**"], "tags-ignore": ["v*"]}
    assert JOBS["release.yml", "checks"]["uses"] == "./.github/workflows/checks.yml"
    # checks.yml sees this workflow's name, so the same group here would cancel the release.
    assert "concurrency" not in WORKFLOWS["release.yml"]


def test_a_release_needs_the_private_rules():
    """Without both, a run would pass with a notice that it skipped them."""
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
    assert "image" in JOBS["release.yml", "release"]["needs"]
    # Either key would let a job run, or pass, after a failure.
    assert not [job for job, body in JOBS.items() for part in [body, *body.get("steps", [])]
                if {"if", "continue-on-error"} & part.keys()]


def test_the_checks_are_complete():
    assert {job for name, job in JOBS if name == "checks.yml"} == {
        "leaks", "gitleaks", "console", "device-scripts", "image"}
    assert "uv run --locked pytest -q" in [
        step.get("run") for step in JOBS["checks.yml", "console"]["steps"]]
    scripts = JOBS["checks.yml", "device-scripts"]
    assert scripts["runs-on"] == "windows-latest"
    assert scripts["env"]["LOCKKEEP_TEST_REGISTRY"] == "1"      # else every test is skipped
    assert "uv run --locked pytest -q tests/test_device_scripts.py" in [
        step.get("run") for step in scripts["steps"]]
    for job in ("leaks", "gitleaks"):       # else they read one commit
        assert JOBS["checks.yml", job]["steps"][0]["with"]["fetch-depth"] == 0


@pytest.mark.parametrize("leak", [0, 1])
def test_a_leak_stops_the_run(tmp_path, leak):
    python = tmp_path / "python3"
    python.write_text(f'#!/bin/sh\necho "$@"\nexit {leak}\n')
    python.chmod(0o755)
    run = subprocess.run(
        ["bash", "-e", "-c", JOBS["checks.yml", "leaks"]["steps"][-1]["run"]],
        capture_output=True, text=True, timeout=60,
        env={"PATH": f"{tmp_path}:{os.environ['PATH']}", "REQUIRED": "true",
             "PRIVATE_LEAK_RULES": "example",
             "PRIVATE_LEAK_RULES_FILE": str(tmp_path / "rules")})
    assert run.returncode == leak
    assert run.stdout.splitlines() == [
        f"scripts/leak_check.py {what} --require-private" for what in ("--tree", "--log")]


def test_what_the_release_publishes():
    steps = JOBS["release.yml", "image"]["steps"]
    [build] = [s["with"] for s in steps if "build-push-action" in s.get("uses", "")]
    assert {key: build.get(key) for key in ("context", "file", "platforms", "push", "tags")} == {
        "context": ".", "file": None, "platforms": "linux/amd64,linux/arm64", "push": True,
        "tags": "${{ needs.version.outputs.image }}"}
    [checkout] = [s["with"] for s in steps if "actions/checkout" in s.get("uses", "")]
    assert "ref" not in checkout
    # A stage for the build machine would put amd64 libraries into the arm64 image.
    assert "--platform" not in (ROOT / "Dockerfile").read_text()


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
                        *args], check=True, capture_output=True,
                       env=os.environ | {"GIT_CONFIG_GLOBAL": os.devnull,
                                         "GIT_CONFIG_SYSTEM": os.devnull})
    origin, copy = tmp_path / "origin", tmp_path / "copy"
    git("init", "-q", "-b", "main", str(origin))
    (origin / "pyproject.toml").write_text('[project]\nversion = "0.1.0rc1"\n')
    git("-C", str(origin), "add", ".")
    git("-C", str(origin), "commit", "-qm", "start")
    git("clone", "-q", str(origin), str(copy))
    return lambda *args: git("-C", str(copy), *args), copy


def check_tag(copy: Path, tag: str) -> tuple[int, str, str]:
    """Run the script of the job `version` as GitHub does."""
    [step] = [s for s in JOBS["release.yml", "version"]["steps"] if s.get("id") == "check"]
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


def run_with_gh(tmp_path, job: str, gh: str, tag: str) -> tuple[int, str]:
    """Run the script of a job that calls `gh`, with a shell script in its place."""
    file = tmp_path / "gh"
    file.write_text(f"#!/bin/sh\n{gh}\n")
    file.chmod(0o755)
    [step] = [s for s in JOBS["release.yml", job]["steps"] if "gh release" in s.get("run", "")]
    assert step["env"] == {"GH_TOKEN": "${{ github.token }}", "TAG": "${{ github.ref_name }}"}
    run = subprocess.run(
        ["bash", "-e", "-c", step["run"]], capture_output=True, text=True, timeout=60,
        env={"PATH": f"{tmp_path}:{os.environ['PATH']}", "TAG": tag,
             "GITHUB_REPOSITORY": "example/lockkeep"})
    return run.returncode, run.stdout


@pytest.mark.parametrize("tag,early", [
    ("v0.1.0", False), ("v0.1.0rc1", True), ("v0.2.0b1", True), ("v0.1.0.dev1", True)])
def test_only_a_final_version_is_a_full_release(tmp_path, tag, early):
    status, call = run_with_gh(tmp_path, "release", 'echo "$@"', tag)
    assert status == 0 and call.startswith(f"release create {tag} ")
    assert ("--prerelease" in call) == early


@pytest.mark.parametrize("gh,status", [
    ("true", 0),                                # no release yet
    ("echo v0.1.0rc1; echo v0.1.00", 0),
    ("echo v0.2.0; echo v0.1.0", 1),
    ("echo HTTP 502 >&2; exit 1", 1),
])
def test_a_published_image_is_not_replaced(tmp_path, gh, status):
    # In the same job as the push, because a run of one job again skips the jobs before it.
    assert run_with_gh(tmp_path, "image", gh, "v0.1.0")[0] == status
    assert "gh release" in JOBS["release.yml", "image"]["steps"][0]["run"]
