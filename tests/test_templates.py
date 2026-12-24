"""Every class a template uses must exist in the token CSS. An undefined one renders unstyled and
nothing else reports it."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSS = (ROOT / "app" / "static" / "css" / "cloudscape.css").read_text()
TEMPLATES = sorted((ROOT / "app" / "templates").glob("*.html"))
# Utility/state classes set by console.js or used as JS hooks, not styled by the sheet.
EXEMPT = {"js-only"}


def defined_classes() -> set[str]:
    return set(re.findall(r"\.([a-zA-Z][a-zA-Z0-9_-]*)", CSS))


def test_every_template_class_is_defined_in_the_token_css():
    known = defined_classes() | EXEMPT
    missing = {}
    for t in TEMPLATES:
        unknown = []
        # Match BOTH quote styles: a `class='typo'` was invisible to a double-quote-only
        # regex, so an unrelated formatting change could defeat the guard.
        for _q, attr in re.findall(r"""class=(["'])(.*?)\1""", t.read_text()):
            # Drop Jinja expressions, then take the literal tokens around them.
            for tok in re.sub(r"\{\{.*?\}\}|\{%.*?%\}", " ", attr).split():
                # `class="badge badge--{{ ... }}"` leaves the PREFIX `badge--`. That is a
                # dynamic class, not an undefined one -- accept it if anything defined starts
                # with it. The pod table in config.html does exactly this and is correct.
                if tok.endswith(("-", "_")):
                    if not any(k.startswith(tok) for k in known):
                        unknown.append(tok)
                elif tok not in known:
                    unknown.append(tok)
        if unknown:
            missing[t.name] = sorted(set(unknown))
    assert not missing, f"undefined CSS classes: {missing}"


def test_every_side_nav_label_is_unique():
    """Two nav items called the same thing is a navigation bug, not a cosmetic one.

    `/models` (the read-only served view) and `/config/models` (the editor) are four items
    apart, in different sections, and the /models banner sends admins to the other one for
    edits. Each label looks right alone, so a reader of the diff doesn't see the clash.
    """
    nav = (Path(__file__).resolve().parents[1] / "app/templates/base.html").read_text()
    labels = re.findall(r'class="side-nav__link[^"]*"[^>]*>([^<]+)</a>', nav)
    assert len(labels) >= 10, f"nav regex matched too little: {labels}"
    dupes = {la for la in labels if labels.count(la) > 1}
    assert not dupes, f"side-nav labels must be unique; duplicated: {sorted(dupes)}"


def test_the_two_model_pages_do_not_share_a_title():
    """Same reason, one layer down: identical <title> makes browser tabs, history and
    bookmarks ambiguous between the served view and the editor."""
    base = Path(__file__).resolve().parents[1] / "app/templates"
    titles = {n: re.search(r"{% block title %}(.*?){% endblock %}",
                           (base / n).read_text()).group(1)
              for n in ("models.html", "config_models.html")}
    assert titles["models.html"] != titles["config_models.html"], titles


def test_the_script_url_is_versioned_like_the_stylesheet():
    """A returning admin's cached console.js would otherwise run against new markup."""
    base = Path("app/templates/base.html").read_text()
    assert "/static/js/console.js?v={{ static_v }}" in base
    import hashlib

    from app.main import templates
    both = b"".join(Path(p).read_bytes() for p in ("app/static/css/cloudscape.css",
                                                   "app/static/js/console.js"))
    assert templates.env.globals["static_v"] == hashlib.sha256(both).hexdigest()[:12]


def test_every_page_has_the_name_of_the_project():
    pages = {t.name: t.read_text() for t in TEMPLATES}
    assert not [name for name, text in pages.items() if "Gateway Admin" in text]
    titles = {name: re.findall("<title>(.*)</title>", text) for name, text in pages.items()}
    assert not [name for name, found in titles.items() if found and "Lockkeep" not in found[0]]
