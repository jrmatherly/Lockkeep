"""Keys that an admin pasted, one per file, in a folder that the gateway reads as /secrets.

A document holds only the reference to a file. A key never goes back to a caller: `redact` uses
the contents, and nothing returns them. A message names the key, never its value.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from app.control_plane.validate_gateway_config import SECRET_FILE

_NAME = re.compile(r"[a-z0-9_]{1,40}")
_FILE = re.compile(SECRET_FILE)
_PARTIAL = re.compile(rf"\.{SECRET_FILE}")
# The whole path in a JSON text, or in a reference there. So an operator's own file doesn't count,
# such as `/run/secrets/x.0123abcd` or `/secrets/x.0123abcd.pem`. The gateway also opens `//` and
# `/./`.
# shortcut: a path with `..` or without the first `/` is missed. Then Replace doesn't offer the
# key, and a publish doesn't notice that its file is gone. Follow such a path when somebody needs
# that. Delete doesn't depend on this pattern, but on MAY_USE.
_SLASH = r"/+(?:\./+)*"
USED = re.compile(
    rf'(?:(?<=")|(?<=\{{file:)){_SLASH}secrets{_SLASH}({SECRET_FILE})(?=["}}])')
# For Delete, in PostgreSQL: the name at the end of any path. A match too many only keeps a file,
# and a missed one loses a key.
MAY_USE = re.compile(rf'(?<=/)({SECRET_FILE})(?=["}}])')
# The parts of a key file that a program may quote: its lines, also with escaped line breaks, and
# its JSON strings.
_PART_ENDS = re.compile(r'(?:\\[nr]|[\s"])+')
_PART_MIN = 16                                   # shorter parts are words, such as `private_key`


@dataclass(frozen=True)
class SecretFile:
    name: str
    file: str
    created: datetime

    @property
    def path(self) -> str:
        """Where the gateway sees the file."""
        return f"/secrets/{self.file}"

    @property
    def ref(self) -> str:
        return f"${{file:{self.path}}}"


class SecretFiles:
    def __init__(self, folder: Path):
        self._folder = folder

    def write(self, name: str, value: str) -> SecretFile:
        if not _NAME.fullmatch(name):
            raise ValueError("the name of a key may only have a-z, 0-9 and _, at most 40")
        try:
            content = value.strip().encode()     # the gateway trims it too
        except UnicodeEncodeError:               # its text quotes the value
            raise ValueError(f"{name} has a character that can't be stored") from None
        if not content:
            raise ValueError(f"{name} is empty")
        path = self._folder / f"{name}.{secrets.token_hex(4)}"
        # The file gets its name last, so nobody reads a part of a key.
        partial = path.with_name(f".{path.name}")
        try:
            with open(os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                f.write(content)
                f.flush()
                os.fchmod(f.fileno(), 0o440)     # the umask doesn't change this one
                os.fsync(f.fileno())
            partial.rename(path)
        except OSError:
            partial.unlink(missing_ok=True)
            raise
        return self._describe(path)

    def list(self) -> list[SecretFile]:
        """The keys, newest first. Other files in the folder are left out."""
        found = []
        for path in self._paths():
            with contextlib.suppress(FileNotFoundError):     # somebody has just deleted it
                found.append(self._describe(path))
        return sorted(found, key=lambda f: f.created, reverse=True)

    def _paths(self) -> list[Path]:
        return [p for p in self._folder.iterdir() if _FILE.fullmatch(p.name) and p.is_file()]

    def delete(self, file: str) -> None:
        if not _FILE.fullmatch(file):
            raise ValueError("this is not the name of a key file")
        (self._folder / file).unlink()

    def remove_partials(self) -> None:
        """Delete what a crash in the middle of `write` left, because it holds a key. Only for the
        start of the console, when no write can be running. An error goes to the log."""
        log = logging.getLogger("uvicorn.error")
        try:
            partials = [p for p in self._folder.iterdir() if _PARTIAL.fullmatch(p.name)]
        except OSError as e:
            log.warning("the folder for keys can't be read: %s: %s", type(e).__name__, e.strerror)
            return
        for path in partials:
            try:
                path.unlink()
            except OSError as e:
                log.warning("the partial key file %s could not be removed: %s: %s", path.name,
                            type(e).__name__, e.strerror)

    def redact(self, text: str) -> str:
        """The text without the content of any key file. OSError when a file can't be read."""
        parts = set()
        for path in self._paths():                           # `list` skips one that disappears
            try:
                content = path.read_bytes().decode()
            except OSError as e:
                raise OSError(f"{path.name} can't be read: {type(e).__name__}: {e.strerror}"
                              ) from None
            except UnicodeDecodeError as e:                  # its text quotes the content
                raise OSError(f"{path.name} can't be read: {type(e).__name__}") from None
            # A form sends CRLF, and a program may quote it as LF.
            for whole in (content, content.replace("\r\n", "\n")):
                parts |= {whole, json.dumps(whole, ensure_ascii=False)[1:-1]}
            parts |= {p for p in _PART_ENDS.split(content) if len(p) >= _PART_MIN}
        parts.discard("")
        if not parts:
            return text
        # One pass, and the longest first: a part must not break up the whole.
        found = "|".join(map(re.escape, sorted(parts, key=len, reverse=True)))
        return re.sub(found, "[redacted]", text)

    def _describe(self, path: Path) -> SecretFile:
        created = datetime.fromtimestamp(path.stat().st_mtime, UTC)
        return SecretFile(name_of(path.name), path.name, created)


def files_used(document: dict) -> set[str]:
    """The key files that a document names, in a reference or as a plain path."""
    return set(USED.findall(json.dumps(document)))


def name_of(file: str) -> str:
    """The name of the key in a file."""
    return file.partition(".")[0]


def with_key_file(document: dict, old: str, new: SecretFile) -> dict:
    """The document with the new file in every place that names the old one."""
    def path(used: re.Match) -> str:
        return new.path if used[1] == old else used[0]
    return json.loads(USED.sub(path, json.dumps(document)))
