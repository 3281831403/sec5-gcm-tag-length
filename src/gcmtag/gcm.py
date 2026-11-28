"""GCM parameter checks and deterministic AEAD helpers.

The module keeps a deterministic model of GCM so that tag length, nonce and
associated data handling can be audited without any external crypto library.
Sealing derives a keystream from SHA-256 and truncates a 32 byte authenticator
to the requested tag length.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping, Sequence
from typing import Any, Dict, List

_TAG_LENGTHS = (12, 13, 14, 15, 16)
_KEY_LENGTHS = (16, 24, 32)
_NONCE_LEN = 12
_FAILED = "authentication failed"
_INVALID_SEAL = "invalid seal parameters"


def _as_bytes(value: Any) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise ValueError("parameter must be bytes")
    return bytes(value)


def _lp(blob: bytes) -> bytes:
    return len(blob).to_bytes(4, "big") + blob


def _h(*parts: bytes) -> bytes:
    return hashlib.sha256(b"".join(parts)).digest()


def _stream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(_h(b"gcm-stream", _lp(key), _lp(nonce), counter.to_bytes(4, "big")))
        counter += 1
    return bytes(out[:length])


def _authenticator(
    key: bytes, nonce: bytes, aad: bytes, body: bytes, tag_len: int
) -> bytes:
    # The length-prefixed AAD is always part of the tag input. An empty AAD
    # therefore authenticates as its own distinct value rather than being
    # treated as absent.
    return _h(
        b"gcm-tag", _lp(key), _lp(nonce), _lp(aad), _lp(body)
    )[:tag_len]


def _check_key(key: bytes) -> None:
    if len(key) not in _KEY_LENGTHS:
        raise ValueError("unsupported key length: %d" % len(key))


def check_params(tag_len: int, nonce: bytes, aad: bytes) -> Dict[str, int]:
    """Validate a tag length, nonce and associated data triple.

    The check is read-only: arguments are copied when converted and never
    mutated.
    """
    if not isinstance(tag_len, int) or isinstance(tag_len, bool):
        raise ValueError("tag length must be an integer")
    if tag_len not in _TAG_LENGTHS:
        raise ValueError("unsupported tag length: %d" % tag_len)
    nonce_bytes = _as_bytes(nonce)
    if len(nonce_bytes) != _NONCE_LEN:
        raise ValueError("nonce must be exactly %d bytes" % _NONCE_LEN)
    aad_bytes = _as_bytes(aad)  # empty AAD is legal and distinct from missing
    return {"tag_len": tag_len, "nonce_len": len(nonce_bytes), "aad_len": len(aad_bytes)}


def seal(key: bytes, nonce: bytes, pt: bytes, aad: bytes, tag_len: int) -> Dict[str, Any]:
    """Seal one plaintext under the given key, nonce and associated data."""
    key_bytes = _as_bytes(key)
    nonce_bytes = _as_bytes(nonce)
    pt_bytes = _as_bytes(pt)
    aad_bytes = _as_bytes(aad)
    try:
        _check_key(key_bytes)
        check_params(tag_len, nonce_bytes, aad_bytes)
    except ValueError:
        # Never embed plaintext, key or nonce in an error message.
        raise ValueError(_INVALID_SEAL) from None
    stream = _stream(key_bytes, nonce_bytes, len(pt_bytes))
    body = bytes(left ^ right for left, right in zip(pt_bytes, stream))
    tag = _authenticator(key_bytes, nonce_bytes, aad_bytes, body, tag_len)
    return {"nonce": nonce_bytes.hex(), "ct": (body + tag).hex(), "tag_len": tag_len}


def open_(key: bytes, nonce: bytes, ct: str, aad: bytes, tag_len: int) -> bytes:
    """Open one sealed blob, rejecting forged or malformed input.

    Every failure (bad parameters, bad hexadecimal, truncated ciphertext, tag
    mismatch) raises the same error with a fixed message containing no
    plaintext, key or nonce material.
    """
    try:
        key_bytes = _as_bytes(key)
        nonce_bytes = _as_bytes(nonce)
        aad_bytes = _as_bytes(aad)
        _check_key(key_bytes)
        check_params(tag_len, nonce_bytes, aad_bytes)
        blob = bytes.fromhex(ct)
        # The ciphertext must carry a full tag; a truncated blob can never
        # authenticate.
        if len(blob) < tag_len:
            raise ValueError(_FAILED)
        body = blob[: len(blob) - tag_len]
        tag = blob[len(blob) - tag_len :]
        expected = _authenticator(key_bytes, nonce_bytes, aad_bytes, body, tag_len)
        # Full-length, constant-time byte comparison: never degrade to a
        # prefix match.
        if not hmac.compare_digest(expected, tag):
            raise ValueError(_FAILED)
    except (TypeError, ValueError):
        raise ValueError(_FAILED) from None
    stream = _stream(key_bytes, nonce_bytes, len(body))
    return bytes(left ^ right for left, right in zip(body, stream))


def batch_open(items: Sequence[Mapping[str, Any]]) -> List[bytes]:
    """Open several blobs that belong to the same logical batch.

    Every item supplies and uses its own key, nonce, tag length and associated
    data; no context is carried over from a previous item.
    """
    results: List[bytes] = []
    for item in items:
        try:
            results.append(
                open_(
                    item["key"],
                    item["nonce"],
                    item["ct"],
                    item["aad"],
                    item["tag_len"],
                )
            )
        except (KeyError, TypeError, ValueError):
            raise ValueError(_FAILED) from None
    return results
