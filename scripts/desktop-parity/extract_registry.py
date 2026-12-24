"""Extract every Desktop settings-registry key (flatKey) from an installed Claude.app asar.

Usage: python3 -I extract_registry.py ASAR [--out DIR]
Writes DIR/registry.tsv (key, scopes, availableInVersion, selfHosted.execution, title,
"remote-disabled" when Desktop takes the key from MDM only, the vendor's pending new name) and
DIR/schema-snippets.json (key -> its minified schema expression).

With --sections it prints the KEY_SECTION literal of app/control_plane/fleet_sections.py instead,
for the keys the console permits. That mode imports the console, so run it from the repo root as:
  PYTHONPATH=. SESSION_SECRET_KEY=x ADMIN_GROUP=y .venv/bin/python \
    scripts/desktop-parity/extract_registry.py ASAR --sections
"""
import argparse
import datetime
import json
import re
import sys
from pathlib import Path


def schema_snippet(data: str, at: int) -> str:
    """The `F(<schema>,{` text enclosing the flatKey at `at`: walk back to the open paren."""
    depth = 0
    for i in range(at - 1, max(at - 6000, 0), -1):
        if data[i] == ")":
            depth += 1
        elif data[i] == "(":
            if depth == 0:
                return re.search(r"\w*$", data[max(i - 20, 0):i]).group(0) + data[i:at]
            depth -= 1
    return ""


def section(data: str, at: int, key: str) -> tuple[str, str]:
    """(category id, group label) of the registry entry whose flatKey is at `at`."""
    seg = data[at:at + 6000]
    nxt = seg.find("flatKey:", 9)
    seg = seg[:nxt] if nxt > 0 else seg
    category = re.search(r'category:"(\w+)"', seg)
    group = re.search(r"[,{]group:([\w$]+)", seg)
    label = None
    if group:
        # minified names repeat across bundles: take the nearest definition before the entry
        pat = re.compile(r"(?<![\w$])" + re.escape(group.group(1))
                         + r'=\w+\(\{defaultMessage:"([^"]*)"')
        hits = list(pat.finditer(data, max(at - 400_000, 0), at))
        label = hits[-1].group(1) if hits else None
    fallback = "Artifacts" if key.startswith(("artifacts", "liveArtifacts")) else "General"
    return category.group(1) if category else "other", label or fallback


def print_sections(data: str) -> None:
    from app.control_plane.fleet import PERMITTED_POLICY_KEYS
    print("KEY_SECTION: dict[str, tuple[str, str]] = {")
    for key in sorted(PERMITTED_POLICY_KEYS):
        at = data.find(f'flatKey:"{key}"')
        if at >= 0:
            category, label = section(data, at, key)
            print(f'    "{key}": ("{category}", "{label}"),')
    print("}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("asar")
    ap.add_argument("--out", default=f".out/desktop-parity-{datetime.date.today()}")
    ap.add_argument("--sections", action="store_true")
    args = ap.parse_args()
    data = Path(args.asar).read_bytes().decode("utf-8", "replace")
    if args.sections:
        print_sections(data)
        return
    rows, snippets = {}, {}
    for m in re.finditer(r'flatKey:"([A-Za-z0-9_.]+)"', data):
        key = m.group(1)
        if key in rows:
            continue
        seg = data[m.start():m.start() + 6000]
        nxt = seg.find("flatKey:", 9)
        if nxt > 0:
            seg = seg[:nxt]
        scopes = re.search(r'scopes:\[([^\]]*)\]', seg)
        found = [re.search(p, seg) for p in (r'availableInVersion:"([^"]+)"',
                                             r'selfHosted:\{execution:"([^"]+)"',
                                             r'title:\w+\(\{defaultMessage:"([^"]*)"')]
        rows[key] = [scopes.group(1).replace('"', "") if scopes else "",
                     *(f.group(1) if f else "" for f in found),
                     "remote-disabled" if 'type:"remote-disabled"' in seg else "",
                     *(re.findall(r'^flatKey:"\w+",newName:"(\w+)"', seg) or [""])]
        snippets[key] = schema_snippet(data, m.start())
    # Every one of these holds today, so a miss means the app's format moved and the patterns
    # above no longer read it. An empty registry would otherwise pass as "nothing missing".
    remote_disabled = sum(r[4] == "remote-disabled" for r in rows.values())
    if len(rows) < 100 or not remote_disabled or \
            sum(not r[0] for r in rows.values()) > len(rows) // 10:
        sys.exit(f"registry format not recognised: {len(rows)} keys, {remote_disabled} "
                 "remote-disabled. Nothing written; fix the patterns in this script")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "registry.tsv").write_text(
        "".join("\t".join([k, *rows[k]]) + "\n" for k in sorted(rows)))
    (out / "schema-snippets.json").write_text(json.dumps(snippets, indent=1, sort_keys=True))
    print(f"{len(rows)} keys -> {out}")


if __name__ == "__main__":
    main()
