from pathlib import Path

import pytest
import yaml

from app.control_plane.model import (
    ConfigError,
    attach_policy,
    import_gateway_yaml,
    render_checked,
    render_gateway_yaml,
    validate_document,
)
from app.control_plane.validate_gateway_config import warn_text
from tests.test_policy_merge import fleet_section, policy_with_desktop_rows, policy_with_lane

FIXTURE = Path(__file__).parent / "fixtures" / "gateway.full.yaml"


def test_attach_policy_renders_content_identical_gateway_yaml():
    doc = import_gateway_yaml(FIXTURE.read_text())
    new = attach_policy(doc, policy_with_desktop_rows(), fleet=fleet_section())
    assert "managed" not in new["gateway"] and "policy" in new
    assert yaml.safe_load(render_gateway_yaml(new)) == yaml.safe_load(render_gateway_yaml(doc))
    assert list(yaml.safe_load(render_gateway_yaml(new)))[-1] == "managed"


def test_documents_without_policy_render_as_before():
    doc = import_gateway_yaml(FIXTURE.read_text())
    assert yaml.safe_load(render_gateway_yaml(doc)) == yaml.safe_load(FIXTURE.read_text())


@pytest.mark.parametrize("floor,warnings", [("2.1.322", 3), ("2.1.323", 0)])
def test_defaults_without_the_suffix_save_and_warn_below_the_version_that_needs_it(
        floor, warnings):
    p = policy_with_lane()
    p["gateway_env"] = {k: x.removesuffix("[1m]") for k, x in p["gateway_env"].items()}
    p["lanes"]["gateway"]["cli"]["set"].update(minimumVersion=floor, requiredMinimumVersion=floor)
    doc = attach_policy(import_gateway_yaml(FIXTURE.read_text()), p)
    validate_document(doc)
    found = warn_text(render_checked(doc))
    assert sum("has no [1m]" in w for w in found) == warnings, found


def test_both_sources_is_rejected():
    doc = import_gateway_yaml(FIXTURE.read_text())
    doc["policy"] = policy_with_lane()
    with pytest.raises(ConfigError, match="both"):
        validate_document(doc)


def test_invalid_policy_is_rejected_as_config_error():
    doc = attach_policy(import_gateway_yaml(FIXTURE.read_text()), policy_with_lane())
    doc["policy"]["mcp"]["allowManagedMcpServersOnly"] = "no"
    with pytest.raises(ConfigError, match="allowManagedMcpServersOnly"):
        validate_document(doc)
