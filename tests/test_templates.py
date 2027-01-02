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


def test_a_button_or_badge_without_a_variant_has_a_look():
    """Else it is the browser's own grey button, and a badge is bare text."""
    for name in ("btn", "badge"):
        rule = re.search(rf"^\.{name} \{{(.*?)^\}}", CSS, re.M | re.S)[1]
        assert "background: var(" in rule and "\n  color: var(" in rule, name


def test_no_question_uses_the_dialog_of_the_browser():
    script = (ROOT / "app/static/js/console.js").read_text()
    assert not re.findall(r"\b(?:confirm|alert|prompt)\(", script)
    # Without these, a form is sent unasked. Only a browser shows that the question works.
    for part in ('"form[data-confirm]"', '"form[data-confirm-scope]"', ".showModal(",
                 "dataset.confirmPool", 'querySelector("textarea")'):
        assert part in script, part
    assert not [t.name for t in TEMPLATES if re.search(r"\bconfirm\(", t.read_text())]


def test_a_form_that_deletes_or_changes_what_is_served_asks_first():
    risky = re.compile(r'versions/[^"]*/(?:publish|cancel|rollback)"|/setup/publish"|btn--danger')
    unasked, seen = [], 0
    for t in TEMPLATES:
        for form in re.findall(r'<form method="post".*?</form>', t.read_text(), re.S):
            if risky.search(form):
                seen += 1
                if "data-confirm" not in form:
                    unasked.append((t.name, form[:90]))
    assert seen >= 13 and not unasked


def test_an_editor_says_which_version_it_copies():
    from app.main import templates
    line = templates.env.get_template("_editing.html").render
    assert "You edit a copy of v7 " in line(base={"id": 7, "state": "active"})
    assert "copy of" not in line(base=None)


def test_a_pod_name_is_never_cut():
    from app.main import templates
    who = templates.env.get_template("_who.html").module.who
    assert 'class="who"' not in who("supervisor:pod-a", {"sub": "a"})
    assert 'class="who"' in who("oidc:b", {"sub": "a"})


def test_a_page_starts_with_a_short_text():
    """Details belong in a `page-help`, which opens on a click."""
    long, seen_headers = {}, 0
    editing = (ROOT / "app/templates/_editing.html").read_text()
    for t in TEMPLATES:
        text = t.read_text().replace('{% include "_editing.html" %}', editing)
        for header in re.findall(r'<div class="page-header"[^>]*>(.*?)\n</div>', text, re.S):
            seen_headers += 1
            seen = re.sub(r"<details.*?</details>", "", header, flags=re.S)
            seen = " ".join(re.sub(r"<[^>]*>|\{%.*?%\}|\{\{.*?\}\}", "", seen).split())
            if len(seen) > 340:
                long[t.name] = len(seen)
    assert seen_headers >= 15 and not long


def test_a_table_that_stacks_names_each_cell():
    """Where the card is narrow, the head is hidden, so a cell shows its own heading."""
    assert "container-type: inline-size" in CSS
    assert re.search(r"^@container .*?content: attr\(data-label\)", CSS, re.M | re.S)
    tables = [(t.name, table) for t in TEMPLATES for table in
              re.findall(r'<table[^>]*\bdata-table--stack.*?</table>',
                         t.read_text(), re.S)]
    assert len(tables) >= 12
    for name, table in tables:
        head = table.split("</thead>")[0]
        heads = [h for h in re.findall("<th(?: [^>]*)?>(.*?)</th>", head) if h]
        labels = re.findall(r'<td[^>]* data-label="([^"]*)"', table)
        # A table can have more than one kind of row.
        assert labels and labels == heads * (len(labels) // len(heads)), name


def test_a_table_with_an_action_stacks():
    """A table that scrolls sideways hides its last column on a phone. Copying is no action."""
    for t in TEMPLATES:
        for table in re.findall(r"<table.*?</table>", t.read_text(), re.S):
            if re.search(r'class="btn\b', table):
                assert "data-table--stack" in table, t.name


def test_every_field_has_a_name():
    """A screen reader reads the name. A placeholder goes away when somebody types."""
    seen, unnamed = 0, []
    for t in TEMPLATES:
        text = t.read_text()
        labels = set(re.findall(r'<label for="([^"]*)"', text))
        wrapped = "".join(re.findall(r"<label>.*?</label>", text, re.S))
        for tag in re.findall(r"<(?:input|select|textarea)\b[^>]*>", text):
            if 'type="hidden"' in tag:
                continue
            seen += 1
            field_id = re.search(r' id="([^"]*)"', tag)
            if not ("aria-label" in tag or field_id and field_id[1] in labels or tag in wrapped):
                unnamed.append((t.name, tag))
    assert seen >= 60 and not unnamed


def test_a_button_in_a_loop_says_what_it_acts_on():
    """Else a screen reader lists the same name once for each row. The name starts with the text
    on the button, because people who speak to the browser say that text."""
    seen, same = 0, []
    for t in TEMPLATES:
        depth = 0
        for part in re.findall(r"""\{% for\b|\{% endfor\b|<button\b.*?</button>|"""
                               r"""<a class="btn\b.*?</a>""", t.read_text(), re.S):
            if part.startswith("{%"):
                depth += 1 if part.split()[1] == "for" else -1
            elif depth:
                seen += 1
                opening, text = re.fullmatch("(<[^>]*>)(.*)</[a-z]+>", part, re.S).groups()
                text = text.strip()
                label = re.search(r'aria-label="([^"]*)"', opening)
                name = label[1] if label else text
                if "{{" not in name or not name.startswith(text):
                    same.append((t.name, part))
    assert seen >= 20 and not same
