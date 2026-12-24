"""json.loads for text an admin typed. It refuses what Python reads but the control plane cannot
store or survive, always as JSONDecodeError, so each caller's one except clause is enough."""
from __future__ import annotations

import json
import math

# Deeper than any document here (single digits), and well under the depth at which deepcopy and
# the YAML dump of a saved version raise RecursionError.
MAX_DEPTH = 100


class _Refused(ValueError):
    pass


def _refuse(token: str):
    raise _Refused(token)


def _finite(token: str) -> float:
    value = float(token)
    return value if math.isfinite(value) else _refuse(token)


def _int(token: str) -> int:
    try:
        return int(token)
    except ValueError:          # over 4300 digits
        return _refuse(token)


class _Duplicate(ValueError):
    pass


def _object(pairs: list) -> dict:
    value = dict(pairs)
    if len(value) != len(pairs):
        raise _Duplicate
    return value


def _duplicate_at(text: str) -> int:
    """Where the object with a repeated name starts. The C parser doesn't say, so this reads the
    text again with Python's own."""
    decoder, starts = json.JSONDecoder(object_pairs_hook=_object), []

    def parse_object(at, *args):
        try:
            return json.decoder.JSONObject(at, *args)
        except _Duplicate:
            starts.append(at[1] - 1)             # innermost first
            raise
    decoder.parse_object = parse_object
    try:
        json.scanner.py_make_scanner(decoder)(text, json.decoder.WHITESPACE.match(text, 0).end())
    except (_Duplicate, RecursionError):
        pass
    return starts[0] if starts else 0


def _too_deep(value, left: int = MAX_DEPTH) -> bool:
    children = value.values() if isinstance(value, dict) else value \
        if isinstance(value, list) else ()
    return left < 0 or any(_too_deep(child, left - 1) for child in children)


def loads(text: str):
    """NaN and Infinity parse in Python and then fail in Postgres's json column. Of two entries
    with one name, Python silently keeps the last."""
    try:
        value = json.loads(text, parse_constant=_refuse, parse_float=_finite, parse_int=_int,
                           object_pairs_hook=_object)
    except _Duplicate:
        raise json.JSONDecodeError("an object holds the same name twice", text,
                                   _duplicate_at(text)) from None
    except _Refused as e:
        token = str(e)
        # Never a number itself: the message reaches a URL, and the text may be a secret.
        named = token.endswith(("NaN", "Infinity"))
        shown = token if named else f"a {len(token)}-character number"
        raise json.JSONDecodeError(f"{shown} is not JSON this console can store", text,
                                   max(text.find(token), 0)) from None
    except RecursionError:
        value = None
        deep = True
    else:
        deep = _too_deep(value)
    if deep:
        raise json.JSONDecodeError(f"nested more than {MAX_DEPTH} levels deep", text, 0)
    return value
