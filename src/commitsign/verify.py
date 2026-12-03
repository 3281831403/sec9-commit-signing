"""Commit signature verification: object ids, keys, signatures, identity checks
and the staged verification.

A verification walks ``fetched -> parsed -> verified -> attested -> reported``.
"""

from __future__ import annotations

import copy
import string

STAGES = ("fetched", "parsed", "verified", "attested", "reported")
MAX_KEYS = 4
OID_LEN = 40
DIGEST_LEN = 64
KEY_ID_LEN = 8
ALGOS = ("gpg", "ssh-ed25519", "ssh-rsa")
_LOWER = set(string.ascii_lowercase)
_DIGITS = set(string.digits)
_HEX = set("0123456789abcdef")
_ID = set(string.ascii_lowercase + string.digits + "-.")


def _hex40(text, what):
    if not isinstance(text, str) or len(text) != OID_LEN:
        raise ValueError("%s must be exactly forty characters" % what)
    if any(char not in _HEX for char in text):
        raise ValueError("%s must be lowercase hex" % what)
    return text


def parse_oid(text):
    """Validate one commit object id."""
    return _hex40(text, "object id")


def _key_id(text):
    if not isinstance(text, str) or len(text) != KEY_ID_LEN:
        raise ValueError("key ids are exactly eight characters")
    if any(char not in _HEX for char in text):
        raise ValueError("key ids are lowercase hex")
    return text


def _identity(text):
    if not isinstance(text, str) or not 3 <= len(text) <= 40:
        raise ValueError("identities must be three to forty characters")
    if text[0] not in _LOWER:
        raise ValueError("identities must start with a letter")
    if text[-1] not in _LOWER and text[-1] not in _DIGITS:
        raise ValueError("identities must end with a letter or a digit")
    if any(char not in _ID for char in text):
        raise ValueError("identity characters are not allowed")
    return text


def _moment(value, what):
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError("%s must be a positive timestamp" % what)
    return value


def parse_key(raw):
    """Validate one trusted signing key."""
    if not isinstance(raw, dict):
        raise ValueError("key must be a mapping")
    if set(raw) - {"id", "fingerprint", "identity", "not_before", "not_after", "algorithms"}:
        raise ValueError("key has unknown fields")
    key_id = _key_id(raw.get("id"))
    fingerprint = _hex40(raw.get("fingerprint"), "fingerprint")
    identity = _identity(raw.get("identity"))
    not_before = _moment(raw.get("not_before"), "not before")
    not_after = _moment(raw.get("not_after"), "not after")
    if not_before > not_after:
        raise ValueError("a key must not expire before it becomes valid")
    raw_algos = raw.get("algorithms")
    if not isinstance(raw_algos, (list, tuple)) or not 1 <= len(raw_algos) <= 3:
        raise ValueError("a key allows one to three algorithms")
    algorithms = []
    for item in raw_algos:
        if item not in ALGOS:
            raise ValueError("algorithm is not supported")
        if item in algorithms:
            raise ValueError("algorithms must be unique")
        algorithms.append(item)
    return {
        "id": key_id,
        "fingerprint": fingerprint,
        "identity": identity,
        "not_before": not_before,
        "not_after": not_after,
        "algorithms": algorithms,
    }


def parse_keyset(keys):
    """Validate up to four uniquely identified keys."""
    if not isinstance(keys, (list, tuple)) or not 1 <= len(keys) <= MAX_KEYS:
        raise ValueError("a keyset holds one to four keys")
    parsed = []
    ids = []
    for item in keys:
        key = parse_key(item)
        if key["id"] in ids:
            raise ValueError("key ids must be unique")
        ids.append(key["id"])
        parsed.append(key)
    return {"keys": parsed, "ids": ids, "stage": "compiled"}


def parse_signature(raw):
    """Validate one commit signature."""
    if not isinstance(raw, dict):
        raise ValueError("signature must be a mapping")
    if set(raw) - {"commit", "key", "algorithm", "signed_at", "digest"}:
        raise ValueError("signature has unknown fields")
    commit = _hex40(raw.get("commit"), "object id")
    key_id = _key_id(raw.get("key"))
    algorithm = raw.get("algorithm")
    if algorithm not in ALGOS:
        raise ValueError("algorithm is not supported")
    signed_at = _moment(raw.get("signed_at"), "signed at")
    digest = raw.get("digest")
    if not isinstance(digest, str) or len(digest) != DIGEST_LEN:
        raise ValueError("digests are sixty-four characters")
    if any(char not in _HEX for char in digest):
        raise ValueError("digests are lowercase hex")
    return {
        "commit": commit,
        "key": key_id,
        "algorithm": algorithm,
        "signed_at": signed_at,
        "digest": digest,
    }


def verify_signature(signature, key):
    """Check one signature against one key."""
    if not isinstance(signature, dict) or "algorithm" not in signature:
        raise ValueError("signatures must be parsed before verification")
    if not isinstance(key, dict) or "algorithms" not in key:
        raise ValueError("keys must be parsed before verification")
    if signature["algorithm"] not in key["algorithms"]:
        return {"valid": False, "reason": "algorithm"}
    if not key["not_before"] <= signature["signed_at"] <= key["not_after"]:
        return {"valid": False, "reason": "window"}
    return {"valid": True, "reason": "ok"}


def verify_commit(keyset, signature, signer):
    """Verify one commit signature and its signer identity."""
    if not isinstance(keyset, dict) or "keys" not in keyset:
        raise ValueError("keysets must be compiled before verification")
    if not isinstance(signature, dict) or "commit" not in signature:
        raise ValueError("signatures must be parsed before verification")
    _identity(signer)
    key = None
    for candidate in keyset["keys"]:
        if candidate["id"] == signature["key"]:
            key = candidate
            break
    if key is None:
        return {"valid": False, "reason": "key", "key": None}
    if signature["algorithm"] not in key["algorithms"]:
        return {"valid": False, "reason": "algorithm", "key": key["id"]}
    if not key["not_before"] <= signature["signed_at"] <= key["not_after"]:
        return {"valid": False, "reason": "window", "key": key["id"]}
    if key["identity"] != signer:
        return {"valid": False, "reason": "identity", "key": key["id"]}
    return {"valid": True, "reason": "ok", "key": key["id"]}


def open_verify(keyset, signature, signer):
    """Open a verification in the fetched stage."""
    if not isinstance(keyset, (list, tuple)):
        raise ValueError("keyset must be a sequence")
    if not isinstance(signature, dict):
        raise ValueError("signature must be a mapping")
    return {
        "stage": "fetched",
        "input_keyset": copy.deepcopy(list(keyset)),
        "input_signature": copy.deepcopy(signature),
        "signer": signer,
        "keys": None,
        "signature": None,
        "result": None,
        "attestation": None,
        "report": None,
    }


def advance_verify(session, stage, payload=None):
    """Move a verification session exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live verification")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("verification stages advance one step at a time")
    state = copy.deepcopy(session)
    if payload is not None:
        raise ValueError("verification stages take no payload")
    if stage == "parsed":
        state["keys"] = parse_keyset(state["input_keyset"])
        state["signature"] = parse_signature(state["input_signature"])
        _identity(state["signer"])
    elif stage == "verified":
        if state["signature"] is None:
            raise ValueError("the signature must be parsed first")
        state["result"] = verify_commit(state["keys"], state["signature"], state["signer"])
    elif stage == "attested":
        if state["result"] is None:
            raise ValueError("the signature must be verified first")
        if not state["result"]["valid"]:
            raise ValueError("only valid commits are attested")
        state["attestation"] = {
            "commit": state["signature"]["commit"],
            "key": state["result"]["key"],
            "algorithm": state["signature"]["algorithm"],
            "signed_at": state["signature"]["signed_at"],
            "digest": state["signature"]["digest"],
        }
    else:
        if state["attestation"] is None:
            raise ValueError("the commit must be attested first")
        state["report"] = {
            "commit": state["attestation"]["commit"],
            "key": state["attestation"]["key"],
            "signer": state["signer"],
            "algorithm": state["attestation"]["algorithm"],
            "signed_at": state["attestation"]["signed_at"],
            "valid": True,
        }
    state["stage"] = stage
    return state


def run_verify(keyset, signature, signer):
    """Verify, attest and report in one call."""
    session = open_verify(keyset, signature, signer)
    session = advance_verify(session, "parsed")
    session = advance_verify(session, "verified")
    session = advance_verify(session, "attested")
    session = advance_verify(session, "reported")
    return dict(session["report"])