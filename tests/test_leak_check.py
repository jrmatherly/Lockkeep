import os
import re
import runpy
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "scripts" / "leak_check.py"
scan = runpy.run_path(str(SCRIPT))["scan"]

ALLOW = {"learn.microsoft.com", "*.vendor.dev"}
PRIVATE = [re.compile("contoso", re.I)]
G = "00000000-0000-4000-8000-000000000001"
REAL = "3f2b8c1e-9d47-4a65-b0f3-" + "7c21d94e5a08"  # split, so the check passes on this file
CORP = "internal-corp" + ".net"


@pytest.mark.parametrize("name,text,bad", [
    ("a.md", f"id {G} at https://otel.example.com", False),
    ("a.md", "see https://learn.microsoft.com/x", False),
    ("a.md", f"id {REAL}", True),
    ("a.md", f"id {REAL.upper()}", True),
    ("a.md", "https://gw." + "internal-corp.net/x", True),
    ("a.md", "mail bob@" + "internal-corp.net", True),
    ("a.md", "https://contoso-like." + "service-" + "now.com/x", True),
    ("a.md", "https://127.1/x and https://{host}/y", False),
    ("a.md", "Welcome to CONTOSO", True),
    ("docs/contoso-notes.md", "clean", True),
    ("a.md", "http://0x7f.1:80 http://[::1]/ http://db:5432 http://a.localhost", False),
    ("a.md", "https://${HOST}:8080/ https://api.{domain}/x", False),
    ("a.md", "https://sub." + "learn.microsoft.com", True),
    ("a.md", "https://docs." + "vendor.dev/x", False),
    ("a.md", "https://" + "vendor.dev/x", True),
    ("a.md", "https://notexample" + ".com", True),
    ("a.md", "https://example.com@" + "internal-corp.net/", True),
    ("a.md", "https://gw." + "internal-corp.net:{port}", True),
    ("a.md", "https://gw." + "internal-corp.net{path}", True),
    ("a.md", r"https://gw\." + r"internal-corp\.net/x", True),
    ("a.md", r"https:\/\/gw." + r"internal-corp.net\/x", True),
    ("a.md", "uses: actions/checkout@v4.1.2 and @pytest.fixture", False),
])
def test_scan(name, text, bad):
    assert bool(scan(name, text.encode(), ALLOW, PRIVATE)) is bad


@pytest.mark.parametrize("text", [
    f"[http://localhost:8080](https://gw.{CORP}/x)",
    f"[http://localhost](https://gw.{CORP})",
    f"https://{{host}}](https://gw.{CORP}/x)",
    f"http://localhost&u=https://gw.{CORP}/x",
    f"https://<tenant>.{CORP}/x",
    f"https://&lt;tenant&gt;.{CORP}/x",
    f"https://<env>-gw.{CORP}/x",
    f"https://(dev|prod).{CORP}/x",
    f"https://{{env}}.{CORP}/x",
    f"https://gw-{{env}}.{CORP}/x",
    f"https://{{cfg['a/b']}}.{CORP}/x",
    f"https://$ENV.{CORP}/x",
    f"https://${{HOST:-gw.{CORP}}}/x",
    f"https://${{A:-${{B:-gw.{CORP}}}}}/x",
    f"https://gw.{CORP}%{{URI}}",
    f"https://gw.{CORP}&a={{b}}",
    f"{{url: https://gw.{CORP}}}",
    "https?://gw" + r"\.internal-corp\.net",
    "https://[^/]+" + r"\.internal-corp\.net",
    r"https://\w+" + r"\.internal-corp\.net",
    "https://.+?" + r"\.internal-corp\.net",
    r"https://(www\.)?" + r"internal-corp\.net",
    "https://[^/]*?" + r"\.internal-corp\.net",
    f'https://${{HOST:-"gw.{CORP}"}}/x',
    f"https://${{HOST:-'gw.{CORP}'}}/x",
    f'"https://${{HOST:-\\"gw.{CORP}\\"}}/x"',
    f"[user]@{CORP}",
    f'"a b"@{CORP}',
    f"bob.@{CORP}",
    f"bob@{{env}}.{CORP}",
])
def test_a_real_host_is_found(text):
    assert scan("a.md", text.encode(), ALLOW, PRIVATE) == ["a.md:1: host not allowed"]


@pytest.mark.parametrize("text", [
    "https://{host}/y",
    "https://<host>/x",
    "https://api.{domain}",
    "https://${HOST}:8080",
    "https://$(cfg.Host)/x https://{settings.host}/x",
    "https://127.1/x",
    "https://(www\\.)?example\\.com/x",
    "https://learn.microsoft.com?next=notes.md",
    'https://${HOST:-"gw.example.com"}/x',
    "http://[::1]:8080/x",
    "[https://learn.microsoft.com](https://learn.microsoft.com/x)",
    "{url: https://example.com}",
    "https://example.com]",
    "https://example.com!",
    "https://example.com&quot;",
    "<td>https://example.com</td><td>notes.md</td>",
    "git@example.com:team.name/repo",
    '["a", "@pytest.fixture"]',
])
def test_a_placeholder_or_allowed_host_is_clean(text):
    assert scan("a.md", text.encode(), ALLOW, PRIVATE) == []


def test_binary_content_is_scanned():
    assert scan("a.bin", b"\xff\x87contoso", ALLOW, PRIVATE)


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-le"])
def test_utf16_content_is_scanned(encoding):
    assert scan("a.ps1", "ok\ncontoso".encode(encoding), ALLOW, PRIVATE)


def test_nul_separates_words_in_binary_content():
    device = [re.compile(r"\bDESKTOP-ZZ12ZZ3\b")]
    assert scan("a.bin", b"host\0DESKTOP-ZZ12ZZ3\0user", ALLOW, device) == [
        "a.bin:1: private rule 1"]


def test_findings_never_contain_the_matched_text():
    assert scan("a.md", b"ok\nContoso", ALLOW, PRIVATE) == ["a.md:2: private rule 1"]
    found = scan("Contoso/a.md", f"CONTOSO {REAL}".encode(), ALLOW, PRIVATE)
    assert len(found) == 3
    assert all(f.startswith("(path hidden):") for f in found)
    assert "contoso" not in "".join(found).lower() and REAL not in "".join(found)


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    (tmp_path / "rules.txt").write_text("# comment\n\n\\bcontoso\\b\n")
    git(root, "init", "-q")
    return root


def run(cwd, *cmd, **env):
    base = {"PATH": os.environ["PATH"], "HOME": str(cwd.parent), "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(cmd, cwd=cwd, env=base | env, capture_output=True, text=True)


def git(cwd, *args, author="Dev", email="dev@example.com", who=("AUTHOR", "COMMITTER")):
    ident = {f"GIT_{role}_{key}": "Dev" if key == "NAME" else "dev@example.com"
             for role in ("AUTHOR", "COMMITTER") for key in ("NAME", "EMAIL")}
    ident |= {f"GIT_{role}_{key}": value for role in who
              for key, value in (("NAME", author), ("EMAIL", email))}
    result = run(cwd, "git", *args, **ident)
    assert result.returncode == 0, result.stderr


def check(cwd, *args, rules="rules.txt", **env):
    result = run(cwd, sys.executable, str(SCRIPT), *args,
                 "--private", str(cwd.parent / rules), **env)
    assert "contoso" not in (result.stdout + result.stderr).lower()
    return result.returncode


def test_a_missing_or_empty_private_file_fails_when_required(repo):
    (repo.parent / "empty.txt").write_text("# only a comment\n\n")
    for rules in ("missing.txt", "empty.txt"):
        assert check(repo, "--tree", "--require-private", rules=rules) == 2
        assert check(repo, "--tree", rules=rules) == 0
        assert check(repo, "--tree", "--require-private", rules=rules,
                     LEAK_CHECK_PUBLIC_ONLY="1") == 0
    assert check(repo, "--tree", "--require-private") == 0


def test_private_rules_path_comes_from_the_environment(repo):
    (repo / "a.md").write_text("contoso")
    result = run(repo, sys.executable, str(SCRIPT), "--tree", "--require-private",
                 PRIVATE_LEAK_RULES_FILE=str(repo.parent / "rules.txt"))
    assert result.returncode == 1


def test_staged_reads_the_index_not_the_working_file(repo):
    (repo / "a.md").write_text("contoso")
    git(repo, "add", "a.md")
    (repo / "a.md").write_text("clean")
    assert check(repo, "--staged") == 1
    git(repo, "add", "a.md")
    (repo / "a.md").write_text("contoso")
    assert check(repo, "--staged") == 0


def test_staged_checks_a_submodule_by_its_path(repo):
    for path, code in (("lib", 0), ("contoso", 1)):
        git(repo, "update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},{path}")
        assert check(repo, "--staged") == code


def test_tree_includes_untracked_files_and_skips_ignored_ones(repo):
    (repo / ".gitignore").write_text("ignored.md\n")
    (repo / "ignored.md").write_text("contoso")
    assert check(repo, "--tree") == 0
    (repo / "link").symlink_to("/srv/contoso")
    assert check(repo, "--tree") == 1
    (repo / "link").unlink()
    (repo / "blob").write_bytes(b"\xffcontoso\xe9")
    assert check(repo, "--tree") == 1
    (repo / "blob").unlink()
    (repo / "new.md").write_text("contoso")
    assert check(repo, "--tree") == 1


def test_message_is_scanned(repo):
    message = repo.parent / "message"
    message.write_text("docs: update\n\nCo-Authored-By: Claude <noreply@anthropic.com>\n")
    assert check(repo, "--message", str(message)) == 0
    message.write_text("docs: update for Contoso\n")
    assert check(repo, "--message", str(message)) == 1


@pytest.mark.parametrize("text,message", [
    ("contoso", "clean"),
    ("\0contoso", "clean"),
    ("clean", "for Contoso"),
])
def test_log_scans_messages_and_lines_later_removed(repo, text, message):
    (repo / "a.md").write_text("start")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "start")
    assert check(repo, "--log") == 0
    (repo / "a.md").write_text(text)
    git(repo, "commit", "-qam", message, "--allow-empty")
    (repo / "a.md").write_text("fixed")
    git(repo, "commit", "-qam", "fixed")
    assert check(repo, "--log") == 1


@pytest.mark.parametrize("who", ["AUTHOR", "COMMITTER"])
def test_log_checks_an_address_against_the_private_rules_only(repo, who):
    git(repo, "commit", "-qm", "start", "--allow-empty", email=f"dev@{CORP}", who=[who])
    assert check(repo, "--log") == 0
    git(repo, "commit", "-qm", "next", "--allow-empty", email="dev@contoso.example", who=[who])
    assert check(repo, "--log") == 1


def test_log_checks_a_message_against_every_rule(repo):
    git(repo, "commit", "-qm", f"clean\n\nSigned-off-by: Dev <dev@{CORP}>", "--allow-empty")
    assert check(repo, "--log") == 1


@pytest.mark.parametrize("who", ["AUTHOR", "COMMITTER"])
def test_log_checks_a_name_against_the_public_rules_only(repo, who):
    git(repo, "commit", "-qm", "start", "--allow-empty", author="Contoso Dev", who=[who])
    assert check(repo, "--log") == 0
    git(repo, "commit", "-qm", "next", "--allow-empty", author=f"dev@{CORP}", who=[who])
    assert check(repo, "--log") == 1


GMAIL = "dev@" + "gmail.com"


@pytest.mark.parametrize("trailer,code", [
    (f"Co-authored-by: Dev <{GMAIL}>", 0),            # GitHub adds this on a squash merge
    (f"co-authored-by: Dev <{GMAIL}>\r", 0),
    (f"Co-authored-by: Contoso Dev <{GMAIL}>", 0),
    ("Co-authored-by: Dev <dev@contoso.example>", 1),
    (f"Co-authored-by: {GMAIL} <dev@example.com>", 1),
    (f"Co-authored-by: Dev <{GMAIL}> https://gw.{CORP}", 1),
    (f"Co-authored-by: Dev <https://gw.{CORP}/{GMAIL}>", 1),
    (f"Signed-off-by: Dev <{GMAIL}>", 1),
    (f"see Co-authored-by: Dev <{GMAIL}>", 1),
])
def test_log_checks_a_co_author_like_an_author(repo, trailer, code):
    git(repo, "commit", "-qm", f"clean\n\n{trailer}\nSigned-off-by: Dev <dev@example.com>",
        "--allow-empty")
    assert check(repo, "--log") == code


def test_a_message_checks_a_co_author_s_address_against_every_rule(repo):
    message = repo.parent / "message"
    message.write_text(f"clean\n\nCo-authored-by: Dev <{GMAIL}>\n")
    assert check(repo, "--message", str(message)) == 1


@pytest.mark.parametrize("rule", ["(?P=contoso)", "(contoso", "contoso{99999999999999999999}"])
def test_a_malformed_private_rule_is_named_by_its_number_only(repo, rule):
    (repo.parent / "bad.txt").write_text(f"# comment\nfine\n{rule}\n")
    result = run(repo, sys.executable, str(SCRIPT), "--tree",
                 "--private", str(repo.parent / "bad.txt"))
    assert (result.returncode, result.stdout) == (2, "")
    assert result.stderr == "leak check: private rule 2 isn't a valid regular expression\n"


def test_log_scans_what_a_merge_commit_adds(repo):
    (repo / "a.md").write_text("start")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "start")
    git(repo, "checkout", "-qb", "side")
    git(repo, "commit", "-qm", "side", "--allow-empty")
    git(repo, "checkout", "-q", "-")
    git(repo, "merge", "-q", "--no-ff", "--no-commit", "side")
    (repo / "a.md").write_text("contoso")
    git(repo, "commit", "-qam", "merge")
    assert check(repo, "--log") == 1


def test_log_ignores_replace_refs(repo):
    git(repo, "commit", "-qm", "for Contoso", "--allow-empty")
    git(repo, "tag", "bad")
    git(repo, "commit", "-qm", "clean", "--allow-empty", "--amend")
    git(repo, "replace", "bad", "HEAD")
    assert check(repo, "--log") == 1


@pytest.mark.parametrize("ref", [
    ("tag", "for-contoso"),
    ("branch", "for-contoso"),
    ("branch", "stash-contoso"),
    ("branch", f"fix-{REAL}"),
    ("update-ref", "refs/remotes/origin/for-contoso", "HEAD"),      # how CI has most branches
    ("tag", "-a", "v1", "-m", "for Contoso"),
    ("tag", "-a", "v1", "-m", "clean\n\nfirst\n\nfor Contoso"),
    ("tag", "-a", "v1", "-m", f"https://gw.{CORP}"),
    ("tag", "-a", "v1", "-m", "-----BEGIN NOTE-----\n\nfor Contoso"),
    ("tag", "-a", "v1", "-m", "-----BEGIN PGP MESSAGE-----\nfor Contoso"),
    ("tag", "-a", "v1", "-m", "-----BEGIN SSH SIGNATURE-----\nx\n"
     "-----END SSH SIGNATURE-----\nfor Contoso"),
    ("tag", "-a", "v1", "-m", "-----BEGIN PGP SIGNATURE-----\nComment: for Contoso\n\nx\n"
     "-----END PGP SIGNATURE-----"),
])
def test_log_scans_refs_and_tags(repo, ref):
    git(repo, "commit", "-qm", "start", "--allow-empty")
    git(repo, "tag", "-a", "v0", "-m", "clean\n\nfirst\n\nsecond")
    assert check(repo, "--log") == 0
    git(repo, *ref)
    assert check(repo, "--log") == 1


def test_log_scans_the_first_name_of_a_renamed_tag(repo):
    git(repo, "commit", "-qm", "start", "--allow-empty")
    git(repo, "tag", "-a", "contoso", "-m", "clean")
    git(repo, "update-ref", "refs/tags/v1", "refs/tags/contoso")
    git(repo, "tag", "-d", "contoso")
    assert check(repo, "--log") == 1


def test_a_finding_in_a_ref_name_does_not_show_the_name(repo):
    git(repo, "commit", "-qm", "start", "--allow-empty")
    git(repo, "update-ref", "refs/stash", "HEAD")
    git(repo, "tag", "for-contoso")
    result = run(repo, sys.executable, str(SCRIPT), "--log",
                 "--private", str(repo.parent / "rules.txt"))
    # The number is the line in the output of `git for-each-ref`, which also lists the stash.
    assert (result.returncode, result.stdout) == (1, "ref 3:1: private rule 1\n")


def test_log_skips_the_stash(repo):
    (repo.parent / "stash.txt").write_text("stash\n")
    git(repo, "commit", "-qm", "start", "--allow-empty")
    git(repo, "update-ref", "refs/stash", "HEAD")
    assert check(repo, "--log", rules="stash.txt") == 0


def test_log_checks_a_tagger_like_an_author(repo):
    git(repo, "commit", "-qm", "start", "--allow-empty")
    git(repo, "tag", "-a", "v1", "-m", "clean", author="Contoso Dev", email=f"dev@{CORP}")
    assert check(repo, "--log") == 0
    git(repo, "tag", "-a", "v2", "-m", "clean", email="dev@contoso.example")
    assert check(repo, "--log") == 1
    git(repo, "tag", "-d", "v2")
    git(repo, "tag", "-a", "v3", "-m", "clean", author=f"dev@{CORP}")
    assert check(repo, "--log") == 1


@pytest.mark.parametrize("trailer,code", [
    (f"Co-authored-by: Contoso Dev <{GMAIL}>", 0),
    ("Co-authored-by: Dev <dev@contoso.example>", 1),
    (f"Co-authored-by: {GMAIL} <dev@example.com>", 1),
])
@pytest.mark.parametrize("gap", ["\n", "\n\n"])
def test_log_checks_a_co_author_in_a_tag_like_an_author(repo, gap, trailer, code):
    git(repo, "commit", "-qm", "start", "--allow-empty")
    git(repo, "tag", "-a", "v1", "-m", f"clean{gap}{trailer}")
    assert check(repo, "--log") == code


def log_output(repo):
    return run(repo, sys.executable, str(SCRIPT), "--log",
               "--private", str(repo.parent / "rules.txt")).stdout


def test_a_finding_in_a_commit_is_not_repeated_for_its_refs(repo):
    git(repo, "commit", "-qm", "for Contoso", "--allow-empty")
    git(repo, "tag", "v1")
    assert re.fullmatch(r"[0-9a-f]{12} commit:1: private rule 1\n", log_output(repo))


@pytest.mark.parametrize("tag", [
    ("-a", "v1", "-m", "clean", "inner"),
    ("-a", "v1", "-m", "clean", "HEAD:a.md"),
    ("-a", "v1", "-m", "clean", "HEAD^{tree}"),
    ("v1", "HEAD:a.md"),
    ("v1", "HEAD^{tree}"),
])
def test_log_refuses_a_tag_that_does_not_lead_straight_to_a_commit(repo, tag):
    # log() reads only commits, so whatever else a tag leads to would go out unread.
    (repo / "a.md").write_text("clean")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "start")
    git(repo, "tag", "-a", "inner", "-m", "clean")
    assert check(repo, "--log") == 0
    git(repo, "tag", *tag)
    assert log_output(repo) == "ref 3: doesn't lead straight to a commit\n"


def test_a_finding_about_a_tagger_does_not_show_the_ref(repo):
    git(repo, "commit", "-qm", "start", "--allow-empty")
    git(repo, "tag", "-a", "for-contoso", "-m", "clean", email="dev@contoso.example")
    assert "ref 2 address:1: private rule 1\n" in log_output(repo)
    assert "contoso" not in log_output(repo)


@pytest.mark.parametrize("message,email", [
    ("for Contoso", "dev@example.com"),
    ("clean", "dev@contoso.example"),
])
def test_log_scans_a_commit_that_only_a_remote_branch_has(repo, message, email):
    git(repo, "commit", "-qm", "start", "--allow-empty")
    git(repo, "checkout", "-qb", "side")
    git(repo, "commit", "-qm", message, "--allow-empty", email=email)
    git(repo, "update-ref", "refs/remotes/origin/side", "HEAD")
    git(repo, "checkout", "-q", "-")
    git(repo, "branch", "-D", "side")
    assert check(repo, "--log") == 1


@pytest.mark.parametrize("message", [b"clean\0for Contoso", "for Contoso".encode("utf-16")])
def test_log_scans_a_tag_s_message_with_a_nul(repo, message):
    git(repo, "commit", "-qm", "start", "--allow-empty")
    (repo.parent / "message").write_bytes(message)
    git(repo, "tag", "-a", "v1", "-F", str(repo.parent / "message"))
    assert check(repo, "--log") == 1


@pytest.mark.parametrize("name,message", [(b"v1", b"na\xefve"), (b"na\xefve", b"clean")])
def test_a_byte_elsewhere_in_a_tag_does_not_hide_its_name(repo, name, message):
    (repo.parent / "accent.txt").write_text("caf\u00e9\n")
    git(repo, "commit", "-qm", "start", "--allow-empty")
    commit = run(repo, "git", "rev-parse", "HEAD").stdout.encode()
    (repo.parent / "tag").write_bytes(
        b"object " + commit + b"type commit\ntag " + name
        + b"\ntagger Dev <dev@example.com> 0 +0000\n\n" + message + b"\n")
    made = run(repo, "git", "hash-object", "-t", "tag", "-w", str(repo.parent / "tag"))
    git(repo, "update-ref", "refs/tags/caf\u00e9", made.stdout.strip())
    assert check(repo, "--log", rules="accent.txt") == 1


def test_log_does_not_scan_the_signature_of_a_tag(repo):
    git(repo, "commit", "-qm", "start", "--allow-empty")
    git(repo, "tag", "-a", "v1", "-m", "clean\n\n-----BEGIN PGP SIGNATURE-----\n\ncontoso\n"
        "-----END PGP SIGNATURE-----")
    assert check(repo, "--log") == 0
