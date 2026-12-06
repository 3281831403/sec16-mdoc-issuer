"""Public acceptance tests for mdoc issuance."""

from __future__ import annotations

import pytest

from mdociss import (
    STAGES,
    assemble,
    assign_digests,
    bind_device_key,
    check_document,
    check_validity,
    compile_policy,
    profile,
    run_issuance,
)

MDL = "org.iso.18013.5.1.mDL"
NS = "org.iso.18013.5.1"
ELEMENTS = ["given_name", "family_name", "birth_date"]


def doc(**over):
    raw = {
        "doc_types": [MDL],
        "namespaces": [{"name": NS, "elements": list(ELEMENTS)}],
        "max_elements": 4,
        "validity_days": 365,
        "digest_alg": "SHA-256",
        "clock_skew": 5,
    }
    raw.update(over)
    return {"issuer": raw}


def element(identifier="given_name", value="Alice"):
    return {"id": identifier, "value": value}


def document(**over):
    raw = {
        "doc_type": MDL,
        "namespaces": [
            {"name": NS, "elements": [element("given_name", "Alice"), element("family_name", "Smith")]}
        ],
    }
    raw.update(over)
    return raw


def validity(**over):
    raw = {"signed": 1000, "valid_from": 1000, "valid_until": 2000}
    raw.update(over)
    return raw


def key(**over):
    raw = {"kty": "EC", "crv": "P-256", "x": "a" * 43, "y": "b" * 43}
    raw.update(over)
    return raw


def flow(server_over=None, document_over=None, validity_over=None, key_over=None, now=1500):
    parsed = compile_policy(doc(**(server_over or {})))
    documented = check_document(parsed, document(**(document_over or {})))
    digested = assign_digests(documented)
    dated = check_validity(digested, validity(**(validity_over or {})), now)
    return assemble(bind_device_key(dated, key(**(key_over or {}))))


def test_element_count_follows_policy():
    wide = document(
        namespaces=[
            {
                "name": NS,
                "elements": [element("given_name", "Alice"), element("family_name", "Smith"), element("birth_date", "1990-01-01"), element("issue_date", "2020-01-01"), element("expiry_date", "2030-01-01")],
            }
        ]
    )
    with pytest.raises(ValueError):
        flow(server_over={"namespaces": [{"name": NS, "elements": ELEMENTS + ["issue_date", "expiry_date"]}]}, document_over=wide)


def test_digest_ids_start_at_zero():
    state = flow()
    rows = state["namespaces"][NS]
    assert [row["digest_id"] for row in rows] == [0, 1]
    assert [row["element_id"] for row in rows] == ["given_name", "family_name"]


def test_signed_must_not_follow_valid_from():
    state = flow(validity_over={"signed": 1500})
    assert state["state"] == "skipped" and state["reason"] == "ordering"
    assert flow(validity_over={"signed": 1000})["state"] == "issued"


def test_value_digest_is_full_length():
    rows = flow()["namespaces"][NS]
    assert all(len(row["digest"]) == 32 for row in rows)


def test_document_shape_is_exact():
    state = flow()
    assert state["state"] == "issued" and state["stages"] == list(STAGES)
    assert state["doc_type"] == MDL
    assert state["device_key"].startswith("dk_") and len(state["device_key"]) == 35
    assert set(state) == {"state", "stage", "stages", "doc_type", "namespaces", "validity", "device_key"}