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
    validate_gateway_config.py: `_catalog_save` catches ConfigError and nothing else, so a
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
    still render (with a banner from the save path) rather than 500 on a malformed stored
    document."""
    try:
        rows = _by_id(document)
    except ConfigError:
        return []
    out = []
    for mid, row in rows.items():
        if mid.endswith(SUFFIX):
            continue
        out.append({"id": mid, "label": row.get("label", "")})
    return out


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


def _first_upstream(document: dict) -> str:
    """The name that `upstream_model` is keyed by: an upstream's `name`, or else its provider."""
    upstreams = document["gateway"].get("upstreams")
    first = upstreams[0] if isinstance(upstreams, list) and upstreams else None
    if not isinstance(first, dict):
        return "anthropic"
    return str(first.get("name", first.get("provider")))


def add_model(document: dict, model_id: str, label: str) -> dict:
    """Append one row for the model, served by the first upstream under the same id."""
    model_id, label = _check_id(model_id), _check_label(label)
    rows = _by_id(document)
    if model_id in rows:
        raise ConfigError(f"{model_id} is already in the catalog")
    doc = copy.deepcopy(document)
    # Through _rows(), never setdefault: `models: null` EXISTS as a key, so setdefault
    # returns None and .extend() raises AttributeError -> a bare 500. _rows() maps both
    # a missing key and a null one to [].
    rows = _rows(doc)
    rows.append({"id": model_id, "label": label,
                 "upstream_model": {_first_upstream(doc): model_id}})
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
