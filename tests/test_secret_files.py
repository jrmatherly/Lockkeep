"""Pasted keys in files: how a file is written, and that a value never comes back out."""
import json
import os
import re
import stat
from datetime import UTC, datetime, timedelta

import pytest
import yaml

from app.control_plane import secret_files
from app.control_plane.secret_files import SecretFiles, files_used, with_key_file
from app.control_plane.validate_gateway_config import FILE_REF, validate_text
from tests.test_routes import MINIMAL
from tests.test_validate_gateway_config import PEM, PEM_LINES

NAME = "provider_anthropic_key"
VALUE = "CorrectHunterBatteryStaple"
KEY_PATHS = ["/secrets/key.00000001", "//secrets/key.00000001", "/secrets//key.00000001",
             "/./secrets/./key.00000001"]            # the gateway opens the same file for each
# The gateway opens the key for these too, but only the search behind Delete finds them.
UNUSUAL_PATHS = ["/run/../secrets/key.00000001", "/secrets/a/../key.00000001",
                 "./secrets/key.00000001", "../secrets/key.00000001", "secrets/key.00000001"]
OWN_PATHS = ["/run/secrets/corp_ca.20261224", "/run/secrets/corp_ca.20261224.pem",
             "/secrets/corp_ca.20261224.pem", "/secrets/corp_ca.202612240",
             "/secrets/old/corp_ca.20261224", "/secrets/KEY.00000001", "/secrets/sa.json",
             f"/secrets/{'x' * 41}.00000000", "see /secrets/corp_ca.20261224",
             "https://secrets/corp_ca.20261224"]


@pytest.fixture
def files(tmp_path):
    return SecretFiles(tmp_path)


def test_a_key_is_written_once_and_the_gateway_can_refer_to_it(files, tmp_path):
    saved = files.write(NAME, f"{VALUE}\n")
    assert saved.name == NAME
    assert re.fullmatch(rf"{NAME}\.[0-9a-f]{{8}}", saved.file)
    assert saved.path == f"/secrets/{saved.file}"
    assert saved.ref == f"${{file:/secrets/{saved.file}}}" and FILE_REF.fullmatch(saved.ref)
    assert abs(datetime.now(UTC) - saved.created) < timedelta(minutes=1)
    assert (tmp_path / saved.file).read_bytes() == VALUE.encode()
    assert [f.name for f in tmp_path.iterdir()] == [saved.file]
    assert files.list() == [saved]


@pytest.mark.parametrize("umask", [0o000, 0o022, 0o077, 0o777])
def test_the_mode_does_not_depend_on_the_umask(files, tmp_path, umask):
    before = os.umask(umask)
    try:
        saved = files.write(NAME, VALUE)
    finally:
        os.umask(before)
    assert stat.S_IMODE((tmp_path / saved.file).stat().st_mode) == 0o440


def test_a_file_gets_its_name_only_when_it_is_complete(files, tmp_path, monkeypatch):
    def no_space(fd):
        [partial] = tmp_path.iterdir()
        assert stat.S_IMODE(partial.stat().st_mode) & 0o007 == 0
        assert files.list() == []
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(secret_files.os, "fsync", no_space)
    with pytest.raises(OSError) as e:
        files.write(NAME, VALUE)
    assert VALUE not in str(e.value)
    assert list(tmp_path.iterdir()) == []


def test_two_writes_of_one_name_give_two_files_newest_first(files, tmp_path):
    old, new = files.write(NAME, "one"), files.write(NAME, "two")
    os.utime(tmp_path / old.file, (1_000_000_000, 1_000_000_000))
    os.utime(tmp_path / new.file, (1_000_000_001, 1_000_000_001))
    assert [f.file for f in files.list()] == [new.file, old.file]
    assert (tmp_path / old.file).read_text() == "one"


def test_inner_line_breaks_are_kept(files, tmp_path):
    value = "first\r\nsecond\nthird"
    assert (tmp_path / files.write(NAME, f"\n{value}\n").file).read_bytes() == value.encode()


@pytest.mark.parametrize("name", ["../x", "A", "", "a/b", "a.b", "a\n", "a" * 41, "\N{BULLET}"])
def test_a_bad_name_is_refused(files, tmp_path, name):
    with pytest.raises(ValueError) as e:
        files.write(name, VALUE)
    assert VALUE not in str(e.value)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("value", ["", " \n", f"{VALUE}\ud800"])
def test_a_value_that_cannot_be_stored_is_refused_by_the_name_of_the_key(files, tmp_path, value):
    with pytest.raises(ValueError, match=NAME) as e:
        files.write(NAME, value)
    assert VALUE not in str(e.value) and "ud800" not in str(e.value)
    assert list(tmp_path.iterdir()) == []


def test_other_files_are_not_listed(files, tmp_path):
    for name in ("sa.json", ".hidden", f"{NAME}.A5807C2F", f"{NAME}.f5807c2f0"):
        (tmp_path / name).write_text("x")
    (tmp_path / f"{NAME}.f5807c2f").mkdir()
    assert files.list() == []


def test_delete_removes_one_file_and_only_a_key(files, tmp_path):
    keep, gone = files.write(NAME, "one"), files.write(NAME, "two")
    files.delete(gone.file)
    assert files.list() == [keep]
    for bad in ("../x", "", "sa.json", f"../{keep.file}", f"{keep.file}\n"):
        with pytest.raises(ValueError):
            files.delete(bad)
    assert files.list() == [keep]


def test_the_list_survives_a_file_that_disappears_but_redact_fails(files, tmp_path, monkeypatch):
    keep, gone = files.write(NAME, "one"), files.write(NAME, VALUE)
    real = secret_files.Path.is_file

    def then_it_goes(path, **kwargs):
        found = real(path, **kwargs)
        if path.name == gone.file:
            path.unlink()
        return found
    monkeypatch.setattr(secret_files.Path, "is_file", then_it_goes)
    assert files.list() == [keep]
    (tmp_path / gone.file).write_text(VALUE)
    with pytest.raises(OSError, match="can't be read"):
        files.redact(f"bad key {VALUE}")


def test_only_the_partial_files_of_a_crash_are_removed(files, tmp_path, caplog):
    kept = {f"{NAME}.0123abcd", ".hidden", f".{NAME}.FFFFFFFF", f".{NAME}.0123abcd.swp",
            f"x.{NAME}.0123abcd", ".gitkeep"}
    for name in kept | {f".{NAME}.0123abcd", f".{NAME}.00000000"}:
        (tmp_path / name).write_text(VALUE)
    (tmp_path / ".a.00000000").mkdir()               # it can't be removed like a file
    files.remove_partials()
    assert {p.name for p in tmp_path.iterdir()} == kept | {".a.00000000"}
    assert ".a.00000000 could not be removed" in caplog.text and VALUE not in caplog.text


def test_a_new_file_replaces_the_old_one_everywhere_and_nothing_else(files):
    new = files.write("key", "x")
    document = {"z": "${file:/secrets/key.00000001}", "a": [
        "/secrets/key.00000001", "/secrets/key.00000002", "/secrets/other_key.00000001",
        "/secrets/key.json", "/run/secrets/key.00000001", "key.00000001",
        "gr\u00fcn", 1.5, None]}
    changed = with_key_file(document, "key.00000001", new)
    assert changed == {"z": new.ref, "a": [new.path, *document["a"][1:]]}
    assert list(changed) == ["z", "a"] and document["z"].endswith("00000001}")


def test_files_used_finds_references_and_plain_paths():
    assert files_used({"gateway": {
        "oidc": {"client_secret": "${file:/secrets/oidc_secret.00000001}",
                 "google_groups": {"service_account_json_path": "/secrets/google.00000002"}},
        "upstreams": [{"auth": {"api_key": "${file:/secrets/key.00000003}"}},
                      {"auth": {"service_account_json": "/secrets/sa.json"}},
                      {"auth": {"api_key": "${KEY}"}}]}}) == {
        "oidc_secret.00000001", "google.00000002", "key.00000003"}


@pytest.mark.parametrize("form", ["{}", "${{file:{}}}"])
def test_files_used_knows_a_key_file_from_a_file_of_the_operator(form):
    for path in KEY_PATHS:
        assert files_used({"a": [form.format(path)]}) == {"key.00000001"}, path
    for path in OWN_PATHS:
        assert files_used({"a": [form.format(path)]}) == set(), path


def test_files_used_finds_a_key_in_every_setting_that_may_read_one():
    """A use that it misses would let somebody delete the key."""
    gateway = yaml.safe_load(MINIMAL.read_text())
    names = (f"key_{i}.00000001" for i in range(10))
    used = []

    def path() -> str:
        used.append(next(names))
        return f"/secrets/{used[-1]}"

    def ref() -> str:
        return f"${{file:{path()}}}"
    gateway["oidc"] |= {"client_secret": ref(), "ca_cert_pem": ref(), "google_groups": {
        "service_account_json_path": path(), "admin_email": "admin@example.com"}}
    gateway["upstreams"] = [
        {"provider": "anthropic", "auth": {"api_key": ref()}},
        {"provider": "bedrock", "region": "us-east-1", "auth": {
            "aws_access_key_id": ref(), "aws_secret_access_key": ref()}},
        {"provider": "vertex", "region": "us-east5", "project_id": "example",
         "auth": {"service_account_json": path()}}]
    assert validate_text(yaml.safe_dump(gateway)) == []
    assert files_used({"gateway": gateway}) == set(used) and len(used) == 7
    assertion = {"oidc": {"client_assertion": {"certificate_pem": ref()}}}
    assert files_used({"gateway": assertion}) == {used[-1]}


KEY_FILE = json.dumps({"type": "service_account", "private_key_id": "0123456789abcdef" * 2,
                       "private_key": f"{PEM}\n"}, indent=2)


@pytest.mark.parametrize("value,quoted,secret", [
    (VALUE, f"bad key {VALUE}.", [VALUE]),
    ("short", "bad key short.", ["short"]),
    ('quo"ted', json.dumps({"key": 'quo"ted'}), ["quo"]),
    ('gr\u00fcn"key', '{"key": "gr\u00fcn\\"key"}', ["gr\u00fcn"]),
    (KEY_FILE, f"bad file {KEY_FILE} end", PEM_LINES),
    (KEY_FILE, f"at {PEM_LINES[0]}\n{PEM_LINES[1]} end", PEM_LINES),
    (KEY_FILE, f"at {PEM_LINES[0]}\\n{PEM_LINES[1]}\\n end", PEM_LINES),
    (KEY_FILE, f"at {PEM_LINES[1]} end", PEM_LINES),
    (KEY_FILE, "id 0123456789abcdef0123456789abcdef", ["0123456789abcdef"]),
], ids=["whole", "short", "escaped", "escaped, not ASCII", "a whole key file", "lines",
        "escaped lines", "one line", "another long value"])
def test_redact_removes_what_a_file_holds(files, value, quoted, secret):
    files.write(NAME, value)
    text = files.redact(quoted)
    assert "[redacted]" in text
    assert not [s for s in secret if s in text], text


def test_redact_removes_every_key_the_older_ones_too(files):
    files.write(NAME, VALUE)
    files.write(NAME, f"{VALUE}-second")
    files.write("oidc_client_secret", "AnotherBatteryStaple")
    text = files.redact(f"a {VALUE} b {VALUE}-second c AnotherBatteryStaple")
    assert text == "a [redacted] b [redacted] c [redacted]"


def test_redact_leaves_other_text_alone(files, tmp_path):
    assert files.redact("boot: refused") == "boot: refused"
    files.write(NAME, KEY_FILE)
    (tmp_path / f"{NAME}.00000000").write_text("")          # an empty file matches everywhere
    text = "boot: refused, private_key of the service_account is no key"
    assert files.redact(text) == text


@pytest.mark.parametrize("content", [None, b"\xff" + VALUE.encode()])
def test_redact_fails_when_a_file_cannot_be_read(files, tmp_path, monkeypatch, content):
    saved = files.write(NAME, VALUE)
    if content is None:
        def refused(path, *a, **k):
            raise PermissionError(13, "Permission denied", str(path))
        monkeypatch.setattr(secret_files.Path, "read_bytes", refused)
    else:
        (tmp_path / saved.file).chmod(0o600)
        (tmp_path / saved.file).write_bytes(content)
    with pytest.raises(OSError, match=NAME) as e:
        files.redact("text")
    assert VALUE not in str(e.value) and "xff" not in str(e.value)
    assert ("Permission denied" in str(e.value)) == (content is None)
    assert "codec" not in str(e.value)
