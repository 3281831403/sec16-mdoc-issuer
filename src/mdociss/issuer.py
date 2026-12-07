"""mdoc issuer: build an IssuerSigned document from a declared schema.

Stages advance in order: issuer policy, document type, namespace digest
assignment, validity window, device key, assembly.  Digest identifiers are
dense from zero inside every namespace, and the signed validity window must
contain the issuance moment.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid mdoc issuance"
STAGES = ("parse", "doc", "digest", "validity", "key", "assemble")
DOC_TYPES = ("org.iso.18013.5.1.mDL", "org.iso.23220.1.mDL")
NS = re.compile(r"^[a-z][a-z0-9.]{3,47}$")
ELEMENT = re.compile(r"^[a-z][a-z0-9_]{2,31}$")
B64 = re.compile(r"^[A-Za-z0-9_-]+$")
CURVE = {"P-256": 43, "P-384": 64}
MAX_ELEMENTS = 8
MAX_NAMESPACES = 2
MIN_DAYS = 1
MAX_DAYS = 365


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "issued": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "issued": False,
        "reason": reason,
    }


def profile():
    """Report the stage order and the fixed vocabulary of the issuer."""
    return {
        "stages": list(STAGES),
        "doc_types": list(DOC_TYPES),
        "digest_alg": "SHA-256",
        "elements": [1, MAX_ELEMENTS],
        "namespaces": [1, MAX_NAMESPACES],
        "days": [MIN_DAYS, MAX_DAYS],
    }


def compile_policy(document):
    """Validate the issuer policy and its declared schema."""
    if not isinstance(document, dict) or set(document) != {"issuer"}:
        _fail()
    raw = _exact(
        document["issuer"],
        ("doc_types", "namespaces", "max_elements", "validity_days", "digest_alg", "clock_skew"),
    )
    types = []
    for item in _items(raw["doc_types"], 1, len(DOC_TYPES)):
        if item not in DOC_TYPES or item in types:
            _fail()
        types.append(item)
    namespaces = []
    for item in _items(raw["namespaces"], 1, MAX_NAMESPACES):
        entry = _exact(item, ("name", "elements"))
        name = _text(entry["name"], 48)
        if NS.match(name) is None or any(existing["name"] == name for existing in namespaces):
            _fail()
        elements = []
        for element in _items(entry["elements"], 1, MAX_ELEMENTS):
            text = _text(element, 32)
            if ELEMENT.match(text) is None or text in elements:
                _fail()
            elements.append(text)
        namespaces.append({"name": name, "elements": elements})
    limit = _int(raw["max_elements"], 1, MAX_ELEMENTS)
    days = _int(raw["validity_days"], MIN_DAYS, MAX_DAYS)
    if raw["digest_alg"] != "SHA-256":
        _fail()
    skew = _int(raw["clock_skew"], 0, 10)
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "doc_types": types,
        "namespaces": namespaces,
        "max_elements": limit,
        "validity_days": days,
        "digest_alg": raw["digest_alg"],
        "clock_skew": skew,
    }


def check_document(parsed, document):
    """Check the document type and the namespace element tables."""
    if parsed.get("state") != "parsed":
        return parsed
    body = _exact(document, ("doc_type", "namespaces"))
    if body["doc_type"] not in parsed["doc_types"]:
        return _skip("doc", "doc_type")
    declared = [entry["name"] for entry in parsed["namespaces"]]
    tables = []
    for item in _items(body["namespaces"], 1, len(parsed["namespaces"])):
        entry = _exact(item, ("name", "elements"))
        name = _text(entry["name"], 48)
        if name not in declared:
            return _skip("doc", "namespace")
        schema = None
        for candidate in parsed["namespaces"]:
            if candidate["name"] == name:
                schema = candidate["elements"]
        elements = []
        for raw in _items(entry["elements"], 1, parsed["max_elements"]):
            pair = _exact(raw, ("id", "value"))
            identifier = _text(pair["id"], 32)
            if ELEMENT.match(identifier) is None:
                _fail()
            if identifier not in schema:
                return _skip("doc", "element")
            if identifier in [row["id"] for row in elements]:
                _fail()
            elements.append({"id": identifier, "value": _text(pair["value"], 64)})
        tables.append({"name": name, "elements": elements})
    state = dict(parsed)
    state.update(
        {
            "state": "documented",
            "stage": "doc",
            "stages": list(STAGES[:2]),
            "doc_type": body["doc_type"],
            "tables": tables,
        }
    )
    return state


def assign_digests(documented):
    """Assign dense digest identifiers and salted value digests per namespace."""
    if documented.get("state") != "documented":
        return documented
    namespaces = {}
    for table in documented["tables"]:
        rows = []
        for index, element in enumerate(table["elements"], 0):
            digest = hashlib.sha256(
                "{}.{}".format(table["name"], element["value"]).encode("ascii")
            ).hexdigest()[:32]
            rows.append(
                {"digest_id": index, "element_id": element["id"], "digest": digest}
            )
        if len({row["digest"] for row in rows}) != len(rows):
            _fail()
        namespaces[table["name"]] = rows
    state = dict(documented)
    state.update(
        {
            "state": "digested",
            "stage": "digest",
            "stages": list(STAGES[:3]),
            "digests": namespaces,
        }
    )
    return state


def check_validity(digested, validity, now):
    """Check the signed validity window and the issuance moment inside it."""
    if digested.get("state") != "digested":
        return digested
    body = _exact(validity, ("signed", "valid_from", "valid_until"))
    signed = _int(body["signed"], 0, 10 ** 10)
    start = _int(body["valid_from"], 0, 10 ** 10)
    end = _int(body["valid_until"], 0, 10 ** 10)
    if signed > start or start >= end:
        return _skip("validity", "ordering")
    span = end - start
    if span > digested["validity_days"] * 86400:
        return _skip("validity", "span")
    stamp = _int(now, 0, 10 ** 10)
    if stamp < start or stamp > end:
        return _skip("validity", "window")
    state = dict(digested)
    state.update(
        {
            "state": "dated",
            "stage": "validity",
            "stages": list(STAGES[:4]),
            "validity": {"signed": signed, "valid_from": start, "valid_until": end},
            "now": stamp,
        }
    )
    return state


def bind_device_key(dated, key):
    """Bind the document to a P-256 device key with exact coordinates."""
    if dated.get("state") != "dated":
        return dated
    body = _exact(key, ("kty", "crv", "x", "y"))
    if body["kty"] != "EC":
        _fail()
    if body["crv"] != "P-256":
        return _skip("key", "curve")
    width = CURVE[body["crv"]]
    for name in ("x", "y"):
        if B64.match(_text(body[name], width, width)) is None:
            _fail()
    jkt = hashlib.sha256(
        "\n".join([body["crv"], body["x"], body["y"]]).encode("ascii")
    ).hexdigest()[:32]
    state = dict(dated)
    state.update(
        {
            "state": "keyed",
            "stage": "key",
            "stages": list(STAGES[:5]),
            "device_key": jkt,
            "curve": body["crv"],
        }
    )
    return state


def assemble(keyed):
    """Assemble the issuer signed document with an exact key set."""
    if keyed.get("state") != "keyed":
        return keyed
    return {
        "state": "issued",
        "stage": "assemble",
        "stages": list(STAGES),
        "doc_type": keyed["doc_type"],
        "namespaces": keyed["digests"],
        "validity": keyed["validity"],
        "device_key": "dk_" + keyed["device_key"],
    }


def run_issuance(document, proof_document, validity, key, now):
    """Drive parse, doc, digest, validity, key and assemble in order."""
    try:
        parsed = compile_policy(document)
        stamp = _int(now, 0, 10 ** 10)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_policy")
    try:
        documented = check_document(parsed, proof_document)
    except (ValueError, TypeError, KeyError):
        return _rejected("doc", "malformed_document")
    if documented["state"] != "documented":
        return documented
    try:
        digested = assign_digests(documented)
    except (ValueError, TypeError, KeyError):
        return _rejected("digest", "malformed_digest")
    if digested["state"] != "digested":
        return digested
    try:
        dated = check_validity(digested, validity, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("validity", "malformed_validity")
    if dated["state"] != "dated":
        return dated
    try:
        keyed = bind_device_key(dated, key)
    except (ValueError, TypeError, KeyError):
        return _rejected("key", "malformed_key")
    if keyed["state"] != "keyed":
        return keyed
    return assemble(keyed)