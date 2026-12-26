import json
from pathlib import Path

import pytest

# These fragments, lanes.gateway.json, fleet/policy.json and gateway.full.yaml are one consistent
# set, so change them together. test_policy_merge.py checks that the first three render the
# `managed` block of gateway.full.yaml.
FIXTURE_ROOT = Path(__file__).parent / "fixtures" / "client-policies"

JSON_FILES = [
    "claude-code/managed-settings.base.json",
    "claude-code/managed-settings.d/10-gateway.linux.json",
    "claude-code/managed-settings.d/10-gateway.macos.json",
    "claude-code/managed-settings.d/10-gateway.windows.json",
    "claude-code/managed-settings.d/20-security.json",
    "claude-code/managed-settings.d/30-mcp.json",
    "claude-code/managed-settings.d/40-otel.json",
    "claude-code/managed-settings.d/50-claudemd.json",
]


def read_tree(root: Path = FIXTURE_ROOT) -> dict[str, str]:
    return {
        str(p.relative_to(root)): p.read_text(encoding="utf-8")
        for p in root.rglob("*") if p.is_file() and p.name != ".DS_Store"
    }


@pytest.mark.parametrize("rel", JSON_FILES)
def test_fixture_json_parses(rel):
    json.loads((FIXTURE_ROOT / rel).read_text())


def test_fixture_has_no_literal_secret():
    from app.control_plane.model import _secret_paths
    for rel in JSON_FILES:
        assert list(_secret_paths(json.loads((FIXTURE_ROOT / rel).read_text()))) == [], rel


from app.control_plane.policy.fragments import (  # noqa: E402
    FRAGMENT_PATHS,
    GATEWAY,
    PolicyError,
    import_fragments,
    render_agents_md,
    render_claudemd_fragment,
    render_fragments,
)


def test_fragment_paths_match_the_fixture():
    assert sorted(FRAGMENT_PATHS) == sorted(read_tree())


def test_the_fixture_tree_ignores_finder_files(tmp_path):
    (tmp_path / "a.json").write_text("{}")
    (tmp_path / ".DS_Store").write_bytes(b"\x00\x00\x00\x01Bud1\xff")
    assert read_tree(tmp_path) == {"a.json": "{}"}


def test_import_shape():
    p = import_fragments(read_tree())
    assert set(p) == {"base", "gateway_env", "api_key_helper", "security", "mcp", "otel",
                      "claude_md"}
    assert "$schema" not in p["base"]
    assert p["api_key_helper"]["windows"].startswith("%USERPROFILE%")
    assert p["gateway_env"]["ANTHROPIC_DEFAULT_OPUS_MODEL"].endswith("[1m]")
    assert p["claude_md"].startswith("#")


def test_round_trip_is_content_identical():
    tree = read_tree()
    out = render_fragments(import_fragments(tree))
    assert set(out) == set(tree)
    for rel in JSON_FILES:
        assert json.loads(out[rel]) == json.loads(tree[rel]), rel
    # The two GENERATED carriers come back byte for byte.
    assert out["claude-code/managed-settings.d/50-claudemd.json"] == \
        tree["claude-code/managed-settings.d/50-claudemd.json"]
    assert out["codex/AGENTS.md"] == tree["codex/AGENTS.md"]
    assert out["claude-code/CLAUDE.md"] == tree["claude-code/CLAUDE.md"]


def test_render_is_deterministic():
    p = import_fragments(read_tree())
    assert render_fragments(p) == render_fragments(json.loads(json.dumps(p)))


def test_claudemd_generator_strips_block_comments_and_collapses_blank_lines():
    md = "# T\n\n<!-- note -->\n\n\n\nbody\n"
    frag = json.loads(render_claudemd_fragment(md))
    assert frag == {"claudeMd": "# T\n\nbody\n"}


def test_agents_md_replaces_the_known_characters_and_keeps_the_rest():
    out = render_agents_md("a — b … c\n")
    assert out.endswith("a -- b ... c\n") and out.isascii()
    out = render_agents_md("a —\n<!-- note\n-->\nsnow ☃ é 你好\n")
    assert out.endswith("a --\nsnow ☃ é 你好\n")


def test_a_tree_without_a_key_helper_round_trips():
    policy = import_fragments(read_tree())
    policy["api_key_helper"] = {"macos": "$HOME/key.sh"}
    out = render_fragments(policy)
    assert "apiKeyHelper" not in json.loads(out[GATEWAY["linux"]])
    assert json.loads(out[GATEWAY["macos"]])["apiKeyHelper"] == "$HOME/key.sh"
    assert import_fragments(out) == policy


def test_per_os_gateway_fragments_must_differ_only_in_api_key_helper():
    tree = read_tree()
    bad = json.loads(tree["claude-code/managed-settings.d/10-gateway.macos.json"])
    bad["env"]["DO_NOT_TRACK"] = "0"
    tree["claude-code/managed-settings.d/10-gateway.macos.json"] = json.dumps(bad)
    with pytest.raises(PolicyError, match="differ beyond apiKeyHelper"):
        import_fragments(tree)
