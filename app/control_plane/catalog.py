"""Typed edits to the document's `gateway.models` catalog.

A SIBLING of model.py in the same sense mcp.py is: it owns one section and nothing else.
A model is ONE row. A document may still carry a `[1m]` twin of a row (same label, same upstream
id). Twins are optional: the gateway marks the 1M models it knows for Desktop itself, and Claude
Code 2.1.323 or later gives them the window without the suffix. Nothing here writes a twin, but
every edit to a row takes its twin along, because the validator refuses a half-edited pair.

The authority on what is legal is validate_gateway_config.py. This module refuses EARLIER and with
a friendlier sentence, and never allows anything the validator would refuse.
"""

from __future__ import annotations

import copy
import re

from app.control_plane.model import ConfigError

SUFFIX = "[1m]"
MODEL_ID = re.compile(r"^[a-z0-9][a-z0-9.-]*$")


def _rows(document: dict) -> list:
    """The catalog list, or a ConfigError naming what is wrong with it.

    A document is untrusted input here for the same reason it is in
    validate_gateway_config.py: `_catalog_save` catches only ConfigError and PolicyError, so a
    wrongly-shaped section reaching an AttributeError would surface to the admin as a bare 500
    with no message. The validator refuses a non-mapping row on every save, but a stored version
    may be older than that rule, so this module must not assume it."""
    gw = document.get("gateway")
    if not isinstance(gw, dict):
        raise ConfigError("this version has no usable gateway section")
    rows = gw.get("models")
    if rows is None:
        return []
    if not isinstance(rows, list):
        raise ConfigError("gateway.models is not a list; edit it as YAML from Gateway config")
    if any(not isinstance(m, dict) for m in rows):
        raise ConfigError(
            "gateway.models contains a row that is not a mapping; edit it as YAML from "
            "Gateway config")
    return rows


def _by_id(document: dict) -> dict[str, dict]:
    return {str(m.get("id")): m for m in _rows(document)}


def catalog_view(document: dict) -> list[dict]:
    """One entry per bare row; a twin is never its own line. Tolerant on READ: the page must
    still render (with the banner from `catalog_problem`) rather than 500 on a malformed stored
    document."""
    try:
        rows = _by_id(document)
    except ConfigError:
        return []
    out = []
    for mid, row in rows.items():
        if mid.endswith(SUFFIX):
            continue
        upstream_model = row.get("upstream_model")
        out.append({"id": mid, "label": row.get("label", ""),
                    "upstream_model": upstream_model if isinstance(upstream_model, dict) else {}})
    return out


def catalog_problem(document: dict) -> str:
    """Why the page can't show or edit this version's catalog, or an empty string."""
    try:
        _rows(document)
    except ConfigError as e:
        return str(e)
    if not upstream_names(document):
        return "gateway.upstreams has no usable provider; edit it as YAML from Gateway config"
    return ""


def _check_id(model_id: str) -> str:
    model_id = (model_id or "").strip()
    if not model_id:
        raise ConfigError("a model id is required")
    if model_id.endswith(SUFFIX):
        raise ConfigError(
            f"pass the id without {SUFFIX} -- a model is one row")
    if not MODEL_ID.match(model_id):
        raise ConfigError(
            "a model id must be lowercase letters, digits, dots and dashes")
    return model_id


def _check_label(label: str) -> str:
    label = (label or "").strip()
    if not label:
        raise ConfigError("a label is required (it is what the picker shows)")
    return label


def upstream_names(document: dict) -> list[str]:
    """The names that `upstream_model` is keyed by, in the gateway's order: an upstream's `name`,
    or else its provider. Empty for a malformed section."""
    gw = document.get("gateway")
    upstreams = gw.get("upstreams") if isinstance(gw, dict) else None
    if not isinstance(upstreams, list) or any(not isinstance(u, dict) for u in upstreams):
        return []
    names = [u.get("name", u.get("provider")) for u in upstreams]
    return names if all(isinstance(n, str) for n in names) else []


def _first_upstream(document: dict) -> str:
    return next(iter(upstream_names(document)), "anthropic")


def _check_upstream_model(document: dict, upstream_model: dict[str, str]) -> dict[str, str]:
    """The map without its blank values. An id is any text: each provider has its own format."""
    names = upstream_names(document)
    if any(name not in names for name in upstream_model):
        raise ConfigError("upstream_model has a key that is not the name of a provider")
    ids = {name: i.strip() for name, i in upstream_model.items() if i.strip()}
    if any(SUFFIX in i for i in ids.values()):
        raise ConfigError(f"upstream_model: each provider's id must be without {SUFFIX}")
    return ids


def add_model(document: dict, model_id: str, label: str,
              upstream_model: dict[str, str] | None = None) -> dict:
    """Append one row for the model. Without provider ids, the first upstream serves it under
    the model's own id."""
    model_id, label = _check_id(model_id), _check_label(label)
    rows = _by_id(document)
    if model_id in rows:
        raise ConfigError(f"{model_id} is already in the catalog")
    ids = _check_upstream_model(document, upstream_model or {})
    doc = copy.deepcopy(document)
    # Through _rows(), never setdefault: `models: null` EXISTS as a key, so setdefault
    # returns None and .extend() raises AttributeError -> a bare 500. _rows() maps both
    # a missing key and a null one to [].
    rows = _rows(doc)
    rows.append({"id": model_id, "label": label,
                 "upstream_model": ids or {_first_upstream(doc): model_id}})
    doc["gateway"]["models"] = rows
    return doc


def relabel_model(document: dict, model_id: str, label: str) -> dict:
    """Relabel a row, and its twin if it has one -- the validator requires the two labels equal."""
    model_id, label = _check_id(model_id), _check_label(label)
    if model_id not in _by_id(document):
        raise ConfigError(f"{model_id} is not in the catalog")
    doc = copy.deepcopy(document)
    for row in _rows(doc):
        if str(row.get("id")) in (model_id, f"{model_id}{SUFFIX}"):
            row["label"] = label
    return doc


def map_model(document: dict, model_id: str, upstream_model: dict[str, str]) -> dict:
    """Replace the provider ids of a row, and of its twin if it has one."""
    model_id = _check_id(model_id)
    if model_id not in _by_id(document):
        raise ConfigError(f"{model_id} is not in the catalog")
    ids = _check_upstream_model(document, upstream_model)
    if not ids:
        raise ConfigError("upstream_model: at least one provider must serve the model")
    doc = copy.deepcopy(document)
    for row in _rows(doc):
        if str(row.get("id")) in (model_id, f"{model_id}{SUFFIX}"):
            row["upstream_model"] = dict(ids)
    return doc


def promote_model(document: dict, model_id: str) -> dict:
    """Move a row (and any twin) to the top. Claude Desktop's default model is the first entry
    of `inferenceModels`, which the gateway derives from this list in order."""
    model_id = _check_id(model_id)
    if model_id not in _by_id(document):
        raise ConfigError(f"{model_id} is not in the catalog")
    if str(_rows(document)[0].get("id")) == model_id:
        raise ConfigError(f"{model_id} is already the first row")
    doc = copy.deepcopy(document)
    rows = _rows(doc)
    pair = [m for mid in (model_id, f"{model_id}{SUFFIX}")
            for m in rows if str(m.get("id")) == mid]
    doc["gateway"]["models"] = pair + [m for m in rows if m not in pair]
    return doc


def remove_model(document: dict, model_id: str) -> dict:
    """Drop a row and any twin."""
    model_id = _check_id(model_id)
    if model_id not in _by_id(document):
        raise ConfigError(f"{model_id} is not in the catalog")
    doc = copy.deepcopy(document)
    doc["gateway"]["models"] = [
        m for m in _rows(doc)
        if str(m.get("id")) not in (model_id, f"{model_id}{SUFFIX}")
    ]
    return doc
