"""Public contract tests for commit signature verification."""

from __future__ import annotations

import pytest

from commitsign import (
    advance_verify,
    open_verify,
    parse_key,
    parse_keyset,
    parse_oid,
    parse_signature,
    run_verify,
    verify_commit,
    verify_signature,
)

OID = "ab" * 20
DIGEST = "cd" * 32
KEY = {
    "id": "a1b2c3d4",
    "fingerprint": "ef" * 20,
    "identity": "team-a",
    "not_before": 100,
    "not_after": 200,
    "algorithms": ["gpg", "ssh-ed25519"],
}
KEY2 = {
    "id": "b1b2c3d4",
    "fingerprint": "12" * 20,
    "identity": "team-b",
    "not_before": 100,
    "not_after": 300,
    "algorithms": ["ssh-rsa"],
}
SIG = {"commit": OID, "key": "a1b2c3d4", "algorithm": "gpg", "signed_at": 150, "digest": DIGEST}


def test_oid_and_key_text() -> None:
    assert parse_oid(OID) == OID
    for bad_oid in (OID[:-2], "zz" * 20, OID.upper()):
        with pytest.raises(ValueError):
            parse_oid(bad_oid)
    assert parse_key(KEY) == KEY
    for bad_key in (
        dict(KEY, id="a1b2c3d"),
        dict(KEY, not_before=300, not_after=200),
        dict(KEY, fingerprint="EF" * 20),
        dict(KEY, algorithms=[]),
        dict(KEY, algorithms=["gpg", "gpg"]),
        dict(KEY, algorithms=["x509"]),
        dict(KEY, identity="Team-a"),
        dict(KEY, extra=1),
    ):
        with pytest.raises(ValueError):
            parse_key(bad_key)


def test_keyset_uniqueness() -> None:
    four = [dict(KEY, id="a1b2c3d%d" % index) for index in range(4)]
    keyset = parse_keyset(four)
    assert keyset["ids"] == ["a1b2c3d0", "a1b2c3d1", "a1b2c3d2", "a1b2c3d3"]
    with pytest.raises(ValueError):
        parse_keyset([KEY, KEY])
    with pytest.raises(ValueError):
        parse_keyset(four + [dict(KEY, id="a1b2c3d4")])
    with pytest.raises(ValueError):
        parse_keyset([])


def test_signature_window_and_algorithm() -> None:
    key = parse_key(KEY)
    assert verify_signature(parse_signature(dict(SIG, signed_at=100)), key) == {"valid": True, "reason": "ok"}
    assert verify_signature(parse_signature(dict(SIG, signed_at=200)), key) == {"valid": True, "reason": "ok"}
    assert verify_signature(parse_signature(dict(SIG, signed_at=99)), key) == {"valid": False, "reason": "window"}
    assert verify_signature(parse_signature(dict(SIG, signed_at=201)), key) == {"valid": False, "reason": "window"}
    other = parse_key(KEY2)
    assert verify_signature(parse_signature(SIG), other) == {"valid": False, "reason": "algorithm"}


def test_commit_reasons() -> None:
    keyset = parse_keyset([KEY, KEY2])
    assert verify_commit(keyset, parse_signature(SIG), "team-a") == {
        "valid": True,
        "reason": "ok",
        "key": "a1b2c3d4",
    }
    assert verify_commit(keyset, parse_signature(dict(SIG, key="ffffffff")), "team-a")["reason"] == "key"
    assert verify_commit(keyset, parse_signature(dict(SIG, key="b1b2c3d4")), "team-b")["reason"] == "algorithm"
    assert verify_commit(keyset, parse_signature(dict(SIG, signed_at=250)), "team-a")["reason"] == "window"
    assert verify_commit(keyset, parse_signature(SIG), "team-admin")["reason"] == "identity"
    assert verify_commit(keyset, parse_signature(SIG), "team-b")["reason"] == "identity"


def test_verification_stages() -> None:
    report = run_verify([KEY], SIG, "team-a")
    assert report == {
        "commit": OID,
        "key": "a1b2c3d4",
        "signer": "team-a",
        "algorithm": "gpg",
        "signed_at": 150,
        "valid": True,
    }
    session = open_verify([KEY], SIG, "team-a")
    with pytest.raises(ValueError):
        advance_verify(session, "verified")
    parsed = advance_verify(session, "parsed")
    with pytest.raises(ValueError):
        advance_verify(parsed, "parsed")
    verified = advance_verify(parsed, "verified")
    attested = advance_verify(verified, "attested")
    reported = advance_verify(attested, "reported")
    with pytest.raises(ValueError):
        advance_verify(reported, "parsed")
    assert reported["report"]["key"] == "a1b2c3d4"
    assert session["signature"] is None
    invalid = open_verify([KEY], SIG, "team-b")
    invalid = advance_verify(invalid, "parsed")
    invalid = advance_verify(invalid, "verified")
    with pytest.raises(ValueError):
        advance_verify(invalid, "attested")