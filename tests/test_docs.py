"""The links between the guides. Links to other sites need the network, so they aren't checked."""
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
# The fixtures are samples for other computers, with links that lead nowhere here. A copy without
# .git has an empty list, and pytest then skips the test. Any other git error stops it.
DOCS = [ROOT / name for name in subprocess.run(
    ["git", "ls-files", "*.md", ":!tests/fixtures"], cwd=ROOT,
    check=(ROOT / ".git").exists(), capture_output=True, text=True).stdout.splitlines()]


def text_of(doc: Path) -> str:
    """The guide without its code blocks: a comment in one looks like a heading."""
    return re.sub(r"^ *```.*?^ *```", "", doc.read_text(), flags=re.M | re.S)


def anchors(doc: Path) -> set[str]:
    """The names that GitHub gives the headings."""
    return {re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-")
            for heading in re.findall(r"^#+ (.+?) *$", text_of(doc), re.M)}


def broken_links(doc: Path) -> list[str]:
    broken = []
    for link in re.findall(r"\]\((?!https?:)([^)\s]+)", text_of(doc)):
        path, _, anchor = link.partition("#")
        target = doc.parent / path if path else doc
        if not target.exists() or anchor and anchor not in anchors(target):
            broken.append(link)
    return broken


@pytest.mark.parametrize("doc", DOCS, ids=lambda doc: str(doc.relative_to(ROOT)))
def test_every_link_leads_to_a_file_and_a_heading(doc):
    assert broken_links(doc) == []


def test_a_broken_link_is_found(tmp_path):
    (tmp_path / "b.md").write_text("# Real `one`\n```\n# not a heading\n```\n")
    doc = tmp_path / "a.md"
    doc.write_text("[1](b.md#real-one) [2](#here) [3](https://example.com/x#y) [4](b.md#gone)\n"
                   "[5](c.md \"Title\") [6](b.md#not-a-heading)\n## Here\n")
    assert broken_links(doc) == ["b.md#gone", "c.md", "b.md#not-a-heading"]
