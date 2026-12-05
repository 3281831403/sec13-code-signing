"""Public smoke tests for code signing verification."""

from __future__ import annotations

import hashlib

import pytest

from codesign import (
    STAGES,
    judge_policy,
    parse_artifact,
    parse_signature,
    pe_digest,
    profile,
    run_verification,
    verify_chain,
    verify_signature,
    verify_timestamp,
)

NOW = 1_700_000_000
PUBLISHER = "CN=Builder"
KEYS = {PUBLISHER: "publisher-key"}
TSA_KEYS = {"tsa-a": "tsa-key"}
ROOTS = ["CN=Root"]
IMAGE = b"PE|HEADER|CODE|" + b"c" * 32
TAIL = b"SIGBLOCK|" + b"0" * 16
BYTES = (IMAGE + TAIL).hex()
DIGEST = hashlib.sha256(IMAGE).hexdigest()

LEAF = {"subject": PUBLISHER, "issuer": "CN=Intermediate", "not_before": NOW - 5000, "not_after": NOW + 5000}
MID = {"subject": "CN=Intermediate", "issuer": "CN=Root", "not_before": NOW - 9000, "not_after": NOW + 9000}
ROOT = {"subject": "CN=Root", "issuer": "CN=Root", "not_before": NOW - 9000, "not_after": NOW + 9000}


def artifact(name="app.exe", bytes_hex=None, publisher=PUBLISHER):
    return {"name": name, "bytes_hex": BYTES if bytes_hex is None else bytes_hex, "publisher": publisher}


def signature(*, digest=DIGEST, publisher=PUBLISHER, chain=None, timestamp=None, sig=None, leaf=None):
    certs = [LEAF, MID, ROOT] if chain is None else chain
    leaf_subject = certs[0]["subject"] if leaf is None else leaf
    if sig is None:
        material = "|".join(("sig", digest, publisher, leaf_subject, KEYS[PUBLISHER]))
        sig = hashlib.sha256(material.encode("ascii")).hexdigest()
    return {
        "digest": digest,
        "publisher": publisher,
        "chain": certs,
        "timestamp": timestamp,
        "signature": sig,
    }


def stamp(time=NOW - 200, tsa="tsa-a", digest=DIGEST, sig=None):
    if sig is None:
        material = "|".join(("tsa", digest, str(time), TSA_KEYS.get(tsa, "tsa-key")))
        sig = hashlib.sha256(material.encode("ascii")).hexdigest()
    return {"tsa": tsa, "time": time, "signature": sig}


def document(**kwargs):
    return signature(timestamp=stamp(), **kwargs)


def test_profile_artifact_and_digest_region():
    assert profile()["stages"] == list(STAGES)
    assert profile()["max_chain"] == 4 and profile()["settle"] == 2
    parsed = parse_artifact(artifact())
    assert parsed["state"] == "artifact" and parsed["stages"] == ["artifact"]
    assert parsed["digest"] == DIGEST
    assert pe_digest(BYTES) == DIGEST
    assert pe_digest(IMAGE.hex()) == DIGEST
    with pytest.raises(ValueError):
        parse_artifact(dict(artifact(), extra=1))
    with pytest.raises(ValueError):
        parse_artifact(artifact(bytes_hex="zz"))
    with pytest.raises(ValueError):
        parse_artifact(artifact(bytes_hex="abc"))
    with pytest.raises(ValueError):
        profile("permissive")


def test_signature_envelope_and_material():
    envelope = parse_signature(document())
    assert envelope["publisher"] == PUBLISHER and len(envelope["chain"]) == 3
    state = verify_signature(parse_artifact(artifact()), envelope, KEYS)
    assert state["state"] == "signature" and state["stages"] == list(STAGES[:2])
    assert state["chain_length"] == 3
    with pytest.raises(ValueError):
        verify_signature(parse_artifact(artifact()), signature(digest="0" * 64), KEYS)
    with pytest.raises(ValueError):
        verify_signature(parse_artifact(artifact()), signature(publisher="CN=Other"), KEYS)
    with pytest.raises(ValueError):
        verify_signature(parse_artifact(artifact()), signature(sig="0" * 64), KEYS)
    stripped = hashlib.sha256(
        ("sig|" + DIGEST + "||" + LEAF["subject"] + "|" + KEYS[PUBLISHER]).encode("ascii")
    ).hexdigest()
    with pytest.raises(ValueError):
        verify_signature(parse_artifact(artifact()), signature(sig=stripped), KEYS)
    with pytest.raises(ValueError):
        verify_signature(parse_artifact(artifact()), parse_signature(document()), {})


def test_chain_anchor_and_windows():
    state = verify_signature(parse_artifact(artifact()), parse_signature(document()), KEYS)
    chained = verify_chain(state, parse_signature(document()), ROOTS, NOW)
    assert chained["state"] == "chain" and chained["stages"] == list(STAGES[:3])
    with pytest.raises(ValueError):
        verify_chain(state, parse_signature(signature(chain=[LEAF, MID, dict(ROOT, subject="CN=Rogue")])), ROOTS, NOW)
    with pytest.raises(ValueError):
        verify_chain(state, parse_signature(signature(chain=[dict(LEAF, not_after=NOW - 1), MID, ROOT])), ROOTS, NOW)
    with pytest.raises(ValueError):
        verify_chain(state, parse_signature(document()), [], NOW)
    with pytest.raises(ValueError):
        verify_chain(state, parse_signature(signature(chain=[dict(LEAF, subject="CN=Other"), MID, ROOT])), ROOTS, NOW)


def test_chain_linkage_and_timestamp_clock():
    state = verify_signature(parse_artifact(artifact()), parse_signature(document()), KEYS)
    broken = [LEAF, dict(MID, issuer="CN=Other"), ROOT]
    with pytest.raises(ValueError):
        verify_chain(state, parse_signature(signature(chain=broken)), ROOTS, NOW)
    chained = verify_chain(state, parse_signature(document()), ROOTS, NOW)
    with pytest.raises(ValueError):
        verify_timestamp(chained, parse_signature(signature(timestamp=stamp(time=NOW + 1))), TSA_KEYS, NOW)
    stamped = verify_timestamp(chained, parse_signature(document()), TSA_KEYS, NOW)
    assert stamped["state"] == "timestamp" and stamped["stages"] == list(STAGES[:4])
    assert stamped["timestamp"] == NOW - 200


def test_timestamp_material_policy_and_pipeline():
    state = verify_signature(parse_artifact(artifact()), parse_signature(document()), KEYS)
    chained = verify_chain(state, parse_signature(document()), ROOTS, NOW)
    wrong = stamp(sig=hashlib.sha256(("tsa|" + "" + "|" + str(NOW - 200) + "|tsa-key").encode("ascii")).hexdigest())
    with pytest.raises(ValueError):
        verify_timestamp(chained, parse_signature(signature(timestamp=wrong)), TSA_KEYS, NOW)
    with pytest.raises(ValueError):
        verify_timestamp(chained, parse_signature(signature(timestamp=stamp(tsa="tsa-z"))), TSA_KEYS, NOW)
    bare = parse_signature(signature(timestamp=None))
    with pytest.raises(ValueError):
        verify_timestamp(chained, bare, TSA_KEYS, NOW, "strict")
    lenient = verify_timestamp(chained, bare, TSA_KEYS, NOW, "relaxed")
    assert lenient["state"] == "timestamp" and lenient["timestamp"] == 0
    judged = judge_policy(lenient, "relaxed")
    assert judged["state"] == "judged" and judged["stages"] == list(STAGES[:5])
    assert judge_policy(lenient, "strict")["state"] == "judged"
    out = run_verification(artifact(), document(), KEYS, TSA_KEYS, ROOTS, "strict", NOW)
    assert out["state"] == "verdict" and out["stages"] == list(STAGES)
    assert out["digest"] == DIGEST and out["chain_length"] == 3
    assert out["status"] == "trusted" and out["timestamp"] == NOW - 200
