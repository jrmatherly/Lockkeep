#!/usr/bin/env python3
"""Refuse real IDs, hosts and private names before they reach a commit.

Findings name the file, line and rule, never the matched text: CI logs may be public.
"""
import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

ALLOW_FILE = Path(__file__).with_name("leak_allow.txt")
PRIVATE_FILE = Path.home() / ".config/lockkeep/private-leaks.txt"

GUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.I)
FAKE_GUID = re.compile(
    r"00000000-0000-(?:0000-0000|4000-8000)-.{12}|11111111-2222-3333-4444-555555555555")
# Also matches the regex forms https?:// and http(s)?://
URL = re.compile(r"http\(?s?\)?\??://", re.I)
EMAIL = re.compile(r"""(?:[\w+%>})*.\]-]|\w["'])@""")
DOMAIN = re.compile(r"(?:[\w-]+\.)+[a-z][\w-]+", re.I)
# The part of a host only known at run time. A group holds text that may name a host itself.
PLACEHOLDER = re.compile(
    r"\$\{\w+:?[-=+]([^{}]*)\}|\$?\{[^{}]*\}|\$\([^()]*\)|\$\w+|\(([^()]*)\)|\[([^\[\]]*)\]"
    r"|<(?!/)[^<>]*>|&lt;[^&]*&gt;|\\[wdS]")
HOST_END = re.compile(r"""[\s/?#"'`\\,;&<>)\]}]""")
IP = re.compile(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}")
# GitHub adds this line on a squash merge, with the name and address of the contributor's account.
CO_AUTHOR = re.compile(rb"^co-authored-by:(.*)<([^<>\s/]+@[\w.-]+)>\s*$", re.I | re.M)
RESERVED = (".example", ".test", ".invalid", ".localhost",
            ".example.com", ".example.org", ".example.net")


def host_text(rest: str) -> str:
    """Return what follows :// or @ up to the end of the host, with "|" around placeholders."""
    def literal(match: re.Match) -> str:
        inner = match[match.lastindex] if match.lastindex else ""
        inner = inner.lstrip("\\\"'")  # a quoted shell default: ${HOST:-"gw.host"}
        return f"|{HOST_END.split(inner)[0]}|"

    rest = rest[:2000]  # shortcut: keeps long lines fast, raise if a host starts later than this
    found = 1
    while found:  # innermost first, for nested placeholders
        rest, found = PLACEHOLDER.subn(literal, rest)
    return HOST_END.split(rest)[0]


def hosts(text: str) -> set[str]:
    def names(after: str) -> set[str]:
        return {name.strip("._-") for name in re.split(r"[^\w.-]+", after)}

    found = set()
    for match in URL.finditer(text):
        found |= names(host_text(text[match.end():]))
    for match in EMAIL.finditer(text):
        address = host_text(text[match.end():]).partition(":")[0]
        found |= {domain[0] for name in names(address) if (domain := DOMAIN.match(name))}
    return {host.lower() for host in found}


def host_allowed(host: str, allow: set[str]) -> bool:
    if "." not in host or IP.fullmatch(host):
        return True
    parents = host.split(".")[1:]
    return (f".{host}".endswith(RESERVED) or host in allow
            or any("*." + ".".join(parents[i:]) in allow for i in range(len(parents))))


def rules_hit(text: str, allow: set[str] | None, private: list[re.Pattern]) -> list[str]:
    """Return the rules that the text breaks. When allow is None, only the private ones run."""
    hits = []
    if allow is not None and any(not FAKE_GUID.fullmatch(g) and g not in allow
                                 for g in GUID.findall(text.lower())):
        hits.append("GUID not allowed")
    # Undo regex and JSON escapes: gw\.host, https:\/\/, (?:a|b)
    plain = re.sub(r"\\([./-])", r"\1", text).replace("(?:", "(")
    # A "?" ends a host, but not as a quantifier: .+? and (www\.)?
    plain = re.sub(r"(?<=[+*)\]])\?", "", plain)
    if allow is not None and not all(host_allowed(host, allow) for host in hosts(plain)):
        hits.append("host not allowed")
    return hits + [f"private rule {n}" for n, rule in enumerate(private, 1)
                   if rule.search(text) or rule.search(plain)]


def decode(data: bytes) -> str:
    try:
        return data.decode()
    except UnicodeDecodeError:
        return data.decode("latin-1")


def scan(name: str, data: bytes, allow: set[str] | None,
         private: list[re.Pattern]) -> list[str]:
    in_path = rules_hit(name, allow, private)
    shown = "(path hidden)" if in_path else name
    # Without NULs UTF-16 text is readable; with spaces for them, strings in binaries stay apart.
    views = {data.replace(b"\0", b""), data.replace(b"\0", b" ")}
    found = {(n, rule) for view in views for n, line in enumerate(decode(view).split("\n"), 1)
             for rule in rules_hit(line, allow, private)}
    return [f"{shown}:{n}: {rule}" for n, rule in [(0, r) for r in in_path] + sorted(found)]


def git(*args: str) -> bytes:
    env = os.environ | {"GIT_NO_REPLACE_OBJECTS": "1"}
    return subprocess.run(["git", *args], check=True, stdout=subprocess.PIPE, env=env).stdout


def changes(*args: str):
    """Yield the path and blob of each file in a raw diff; the blob is "" for a submodule."""
    raw = git(*args, "--raw", "-z", "--no-abbrev", "--no-renames", "--diff-filter=d").split(b"\0")
    for meta, path in zip(raw[::2], raw[1::2]):
        _, mode, _, blob, _ = meta.decode().split()
        yield os.fsdecode(path), "" if mode == "160000" else blob


def read_blob(blob: str) -> bytes:
    return git("cat-file", "blob", blob) if blob else b""


def staged():
    for path, blob in changes("diff", "--cached"):
        yield "", path, read_blob(blob)


def tree():
    listed = git("ls-files", "--cached", "--others", "--exclude-standard", "-z").split(b"\0")
    for path in sorted({os.fsdecode(p) for p in listed if p}):
        file = Path(path)
        if file.is_symlink():
            yield "", path, os.fsencode(os.readlink(file))
        else:
            yield "", path, file.read_bytes() if file.is_file() else b""


def log():
    # Reads each file version whole, because a patch leaves out binary content.
    # shortcut: one git process per file version, use `cat-file --batch` if history makes it slow
    seen = set()
    for commit in git("rev-list", "--exclude=refs/stash", "--all").decode().split():
        where = f"{commit[:12]} "
        message = git("show", "-s", "--no-show-signature", "--format=%B", commit)
        yield where, "commit", CO_AUTHOR.sub(b"", message)
        for change in changes("diff-tree", "--root", "-r", "-m", "--no-commit-id", commit):
            if change not in seen:
                seen.add(change)
                yield where, change[0], read_blob(change[1])


def people():
    """The names and the addresses of each commit's author, committer and co-authors."""
    # Apart from log(), because GitHub's merge commit of a pull request has the name and address of
    # the contributor's account, which they can't change here.
    for commit in git("rev-list", "--exclude=refs/stash", "--all").decode().split():
        shown = git("show", "-s", "--no-show-signature", "--format=%an%n%cn%n%ae%n%ce%n%B", commit)
        *names, author, committer, message = shown.split(b"\n", 4)
        co_authors = CO_AUTHOR.findall(message)
        yield (f"{commit[:12]} ", b"\n".join(names + [name for name, _ in co_authors]),
               b"\n".join([author, committer, *(address for _, address in co_authors)]))


def read_rules(file: Path) -> list[str]:
    lines = (line.strip() for line in file.read_text().splitlines())
    return [line for line in lines if line and not line.startswith("#")]


def compile_rules(rules: list[str]) -> list[re.Pattern]:
    compiled = []
    for n, rule in enumerate(rules, 1):
        try:
            # ASCII, so that \b also holds next to the accented letters binary data decodes to
            compiled.append(re.compile(rule, re.I | re.A))
        except (re.error, OverflowError, RecursionError):      # the error quotes the rule
            print(f"leak check: private rule {n} isn't a valid regular expression",
                  file=sys.stderr)
            sys.exit(2)
    return compiled


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--staged", action="store_true", help="scan the staged files")
    source.add_argument("--tree", action="store_true", help="scan tracked and new files")
    source.add_argument("--log", action="store_true", help="scan every commit")
    source.add_argument("--message", type=Path, metavar="FILE", help="scan a commit message")
    parser.add_argument("--private", type=Path, metavar="FILE",
                        default=os.environ.get("PRIVATE_LEAK_RULES_FILE") or PRIVATE_FILE,
                        help="private rules, one regular expression per line")
    parser.add_argument("--require-private", action="store_true",
                        help="exit 2 without private rules, unless LEAK_CHECK_PUBLIC_ONLY=1")
    args = parser.parse_args()

    private = read_rules(args.private) if args.private.is_file() else []
    if not private:
        print("leak check: no private rules found", file=sys.stderr)
        if args.require_private and os.environ.get("LEAK_CHECK_PUBLIC_ONLY") != "1":
            return 2
    private = compile_rules(private)
    allow = {entry.lower() for entry in read_rules(ALLOW_FILE)}

    if args.message:
        items = [("", "commit message", args.message.read_bytes())]
    else:
        os.chdir(os.fsdecode(git("rev-parse", "--show-toplevel").rstrip(b"\n")))
        items = staged() if args.staged else tree() if args.tree else log()
    findings = [where + finding for where, path, data in items
                for finding in scan(path, data, allow, private)]
    if args.log:
        # A private rule can match a common first name. An address can be on any host.
        findings += [where + finding for where, names, addresses in people()
                     for finding in (scan("commit name", names, allow, [])
                                     + scan("commit address", addresses, None, private))]
    print("\n".join(findings), end="\n" if findings else "")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
