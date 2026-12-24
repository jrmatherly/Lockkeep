import pytest
from pydantic import ValidationError

from app.config import Settings


def test_control_plane_disabled_by_default(monkeypatch):
    monkeypatch.delenv("CONTROL_PLANE_DATABASE_URL", raising=False)
    monkeypatch.delenv("CONTROL_PLANE_TOKEN", raising=False)
    s = Settings()
    assert s.control_plane_database_url == ""
    assert s.control_plane_token == ""


def test_control_plane_settings_must_be_set_together(monkeypatch):
    monkeypatch.setenv("CONTROL_PLANE_DATABASE_URL", "postgresql://x")
    monkeypatch.delenv("CONTROL_PLANE_TOKEN", raising=False)
    with pytest.raises(ValidationError, match="set together"):
        Settings()


def test_export_token_is_optional_and_empty_by_default(monkeypatch):
    monkeypatch.delenv("CONTROL_PLANE_DATABASE_URL", raising=False)
    monkeypatch.delenv("CONTROL_PLANE_TOKEN", raising=False)
    monkeypatch.delenv("CONTROL_PLANE_EXPORT_TOKEN", raising=False)
    assert Settings().control_plane_export_token == ""


def test_export_token_requires_the_database_url(monkeypatch):
    monkeypatch.delenv("CONTROL_PLANE_DATABASE_URL", raising=False)
    monkeypatch.delenv("CONTROL_PLANE_TOKEN", raising=False)
    monkeypatch.setenv("CONTROL_PLANE_EXPORT_TOKEN", "export-token-32-bytes-minimum-0000000")
    with pytest.raises(ValidationError, match="requires CONTROL_PLANE_DATABASE_URL"):
        Settings()


def test_export_token_must_differ_from_the_supervisor_token(monkeypatch):
    monkeypatch.setenv("CONTROL_PLANE_DATABASE_URL", "postgresql://x")
    monkeypatch.setenv("CONTROL_PLANE_TOKEN", "same-token-32-bytes-minimum-000000000")
    monkeypatch.setenv("CONTROL_PLANE_EXPORT_TOKEN", "same-token-32-bytes-minimum-000000000")
    with pytest.raises(ValidationError, match="must differ from CONTROL_PLANE_TOKEN"):
        Settings()


def test_export_token_accepted_with_the_pair(monkeypatch):
    monkeypatch.setenv("CONTROL_PLANE_DATABASE_URL", "postgresql://x")
    monkeypatch.setenv("CONTROL_PLANE_TOKEN", "supervisor-token-32-bytes-minimum-0000")
    monkeypatch.setenv("CONTROL_PLANE_EXPORT_TOKEN", "export-token-32-bytes-minimum-0000000")
    assert Settings().control_plane_export_token.startswith("export-")


def test_an_admin_group_variable_is_not_read(monkeypatch):
    monkeypatch.setenv("ADMIN_GROUP", "example-admins")
    assert "example-admins" not in str(Settings().model_dump())


def test_the_gateway_address_has_no_default(monkeypatch):
    monkeypatch.delenv("GATEWAY_BASE_URL", raising=False)
    with pytest.raises(ValidationError, match="gateway_base_url"):
        Settings()


@pytest.mark.parametrize("code", ["short-code-0001", "   ", "x" + " " * 20])
def test_a_short_setup_code_is_refused_without_showing_it(monkeypatch, code):
    monkeypatch.setenv("SETUP_TOKEN", code)
    with pytest.raises(ValidationError, match="SETUP_TOKEN needs at least 16 characters") as e:
        Settings()
    assert "input_value" not in str(e.value) and "short-code" not in str(e.value)


def test_a_setup_code_of_16_characters_is_accepted(monkeypatch):
    assert Settings().setup_token == ""
    monkeypatch.setenv("SETUP_TOKEN", "x" * 16)
    assert Settings().setup_token == "x" * 16
