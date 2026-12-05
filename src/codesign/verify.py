"""Code signing: digest region, signature, certificate chain, timestamp."""

from __future__ import annotations

import hashlib

ERROR = "invalid code signature"
STAGES = ("artifact", "signature", "chain", "timestamp", "policy", "verdict")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
MARKER = "SIGBLOCK"
HEX = frozenset("0123456789abcdef")
HEX_ANY_CASE = frozenset("0123456789abcdefABCDEF")
MAX_NAME = 128
MAX_BYTES = 8192
MAX_CHAIN = 4
MAX_PUBLISHER = 128


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii() or not value.isprintable():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, width=None, lower_only=True):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not value or (width is not None and len(value) != width):
        raise ValueError(ERROR)
    allowed = HEX if lower_only else HEX_ANY_CASE
    if len(value) % 2 != 0 or any(char not in allowed for char in value):
        raise ValueError(ERROR)
    return value


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary and the verification budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "marker": MARKER,
        "max_chain": MAX_CHAIN,
        "settle": 2,
    }


def pe_digest(bytes_hex):
    """Hash only the image bytes that precede the signature block."""
    data = bytes.fromhex(_hex(bytes_hex, lower_only=False))
    marker = MARKER.encode("ascii")
    cut = data.find(marker)
    if cut != -1:
        data = data[:cut]
    return hashlib.sha256(data).hexdigest()


def parse_artifact(document):
    """Validate the signed artifact and derive its image digest."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"name", "bytes_hex", "publisher"}:
        raise ValueError(ERROR)
    name = _text(document["name"], MAX_NAME)
    raw = _hex(document["bytes_hex"], lower_only=False)
    if len(raw) > MAX_BYTES:
        raise ValueError(ERROR)
    publisher = _text(document["publisher"], MAX_PUBLISHER)
    return {
        "state": "artifact",
        "stage": "artifact",
        "stages": list(STAGES[:1]),
        "name": name,
        "publisher": publisher,
        "digest": pe_digest(raw),
        "chain_length": 0,
        "timestamp": 0,
        "policy": "",
    }


def parse_signature(document):
    """Validate the signature envelope shape."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {
        "digest",
        "publisher",
        "chain",
        "timestamp",
        "signature",
    }:
        raise ValueError(ERROR)
    digest = _hex(document["digest"], 64)
    publisher = _text(document["publisher"], MAX_PUBLISHER)
    chain = document["chain"]
    if not isinstance(chain, list) or not 1 <= len(chain) <= MAX_CHAIN:
        raise ValueError(ERROR)
    certs = []
    for item in chain:
        if not isinstance(item, dict) or set(item) != {
            "subject",
            "issuer",
            "not_before",
            "not_after",
        }:
            raise ValueError(ERROR)
        certs.append(
            {
                "subject": _text(item["subject"], MAX_PUBLISHER),
                "issuer": _text(item["issuer"], MAX_PUBLISHER),
                "not_before": _count(item["not_before"], 0, 10**10),
                "not_after": _count(item["not_after"], 0, 10**10),
            }
        )
    timestamp = document["timestamp"]
    if timestamp is not None:
        if not isinstance(timestamp, dict) or set(timestamp) != {
            "tsa",
            "time",
            "signature",
        }:
            raise ValueError(ERROR)
        timestamp = {
            "tsa": _text(timestamp["tsa"], 64),
            "time": _count(timestamp["time"], 0, 10**10),
            "signature": _hex(timestamp["signature"], 64),
        }
    signature = _hex(document["signature"], 64)
    return {
        "digest": digest,
        "publisher": publisher,
        "chain": certs,
        "timestamp": timestamp,
        "signature": signature,
    }


def _signature_material(digest, publisher, leaf, key):
    return "|".join(("sig", digest, publisher, leaf, key))


def verify_signature(state, envelope, keys):
    """Check the publisher signature over the image digest."""
    if state.get("state") != "artifact":
        return state
    if not isinstance(keys, dict) or not keys:
        raise ValueError(ERROR)
    if envelope["digest"] != state["digest"]:
        raise ValueError(ERROR)
    if envelope["publisher"] != state["publisher"]:
        raise ValueError(ERROR)
    if envelope["publisher"] not in keys:
        raise ValueError(ERROR)
    leaf = envelope["chain"][0]["subject"]
    expected = hashlib.sha256(
        _signature_material(
            state["digest"],
            envelope["publisher"],
            leaf,
            keys[envelope["publisher"]],
        ).encode("ascii")
    ).hexdigest()
    if envelope["signature"] != expected:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "signature"
    out["stage"] = "signature"
    out["stages"] = list(STAGES[:2])
    out["chain_length"] = len(envelope["chain"])
    return out


def verify_chain(state, envelope, roots, now=0):
    """Check the certificate chain up to a trusted root."""
    if state.get("state") != "signature":
        return state
    if not isinstance(roots, list) or not roots:
        raise ValueError(ERROR)
    now = _count(now, 0, 10**10)
    chain = envelope["chain"]
    if chain[0]["subject"] != state["publisher"]:
        raise ValueError(ERROR)
    for index, cert in enumerate(chain):
        if cert["not_before"] > now or cert["not_after"] < now:
            raise ValueError(ERROR)
        if index + 1 < len(chain):
            if cert["issuer"] != chain[index + 1]["subject"]:
                raise ValueError(ERROR)
    if chain[-1]["subject"] not in roots:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "chain"
    out["stage"] = "chain"
    out["stages"] = list(STAGES[:3])
    out["chain"] = chain
    return out


def _timestamp_material(digest, time, key):
    return "|".join(("tsa", digest, str(time), key))


def verify_timestamp(state, envelope, tsa_keys, now=0, policy=DEFAULT_POLICY):
    """Check the timestamp countersignature when one is present."""
    if state.get("state") != "chain":
        return state
    if policy not in POLICIES:
        raise ValueError(ERROR)
    now = _count(now, 0, 10**10)
    stamp = envelope["timestamp"]
    if stamp is None:
        if policy == "strict":
            raise ValueError(ERROR)
        out = dict(state)
        out["state"] = "timestamp"
        out["stage"] = "timestamp"
        out["stages"] = list(STAGES[:4])
        out["timestamp"] = 0
        return out
    if not isinstance(tsa_keys, dict) or not tsa_keys:
        raise ValueError(ERROR)
    if stamp["tsa"] not in tsa_keys:
        raise ValueError(ERROR)
    if stamp["time"] > now:
        raise ValueError(ERROR)
    leaf = envelope["chain"][0]
    if stamp["time"] < leaf["not_before"] or stamp["time"] > leaf["not_after"]:
        raise ValueError(ERROR)
    expected = hashlib.sha256(
        _timestamp_material(
            state["digest"], stamp["time"], tsa_keys[stamp["tsa"]]
        ).encode("ascii")
    ).hexdigest()
    if stamp["signature"] != expected:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "timestamp"
    out["stage"] = "timestamp"
    out["stages"] = list(STAGES[:4])
    out["timestamp"] = stamp["time"]
    return out


def judge_policy(state, policy=DEFAULT_POLICY):
    """Apply the chain length policy before the verdict."""
    if state.get("state") != "timestamp":
        return state
    if policy not in POLICIES:
        raise ValueError(ERROR)
    settle = 2 if policy == "strict" else 1
    if state["chain_length"] < settle:
        raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "judged"
    out["stage"] = "policy"
    out["stages"] = list(STAGES[:5])
    out["policy"] = policy
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "name": "",
        "publisher": "",
        "digest": "",
        "chain_length": 0,
        "timestamp": 0,
        "policy": "",
    }


def run_verification(
    artifact, document, keys, tsa_keys, roots, policy=DEFAULT_POLICY, now=0
):
    """Walk artifact, signature, chain, timestamp, policy and verdict."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        state = parse_artifact(artifact)
    except ValueError:
        return _reject("artifact", "malformed_artifact")
    try:
        envelope = parse_signature(document)
    except ValueError:
        return _reject("signature", "malformed_signature")
    try:
        state = verify_signature(state, envelope, keys)
    except ValueError:
        return _reject("signature", "signature_bad")
    try:
        state = verify_chain(state, envelope, roots, now)
    except ValueError:
        return _reject("chain", "chain_bad")
    try:
        state = verify_timestamp(state, envelope, tsa_keys, now, policy)
    except ValueError:
        return _reject("timestamp", "timestamp_bad")
    try:
        state = judge_policy(state, policy)
    except ValueError:
        return _reject("policy", "policy_denied")
    return {
        "state": "verdict",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "name": state["name"],
        "publisher": state["publisher"],
        "digest": state["digest"],
        "chain_length": state["chain_length"],
        "timestamp": state["timestamp"],
        "policy": policy,
        "status": "trusted",
    }
