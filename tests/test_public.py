"""Public smoke tests for GCM tag length policy and associated data."""

from __future__ import annotations

import pytest

from gcmtag import batch_open, check_params, open_, seal

KEY = bytes(range(16))
NONCE = bytes(range(12))
AAD = b"header-context"


def test_zero_tag_length_is_rejected() -> None:
    with pytest.raises(ValueError):
        check_params(0, NONCE, AAD)


def test_short_nonce_is_rejected() -> None:
    with pytest.raises(ValueError):
        seal(KEY, b"short", b"payload", AAD, 16)


def test_short_key_is_rejected() -> None:
    with pytest.raises(ValueError):
        seal(b"k" * 10, NONCE, b"payload", AAD, 16)


def test_wrong_aad_fails_to_open() -> None:
    sealed = seal(KEY, NONCE, b"payload", AAD, 16)
    with pytest.raises(ValueError):
        open_(KEY, NONCE, sealed["ct"], b"other-context", 16)


def test_batch_open_uses_each_item_nonce() -> None:
    second_nonce = bytes(range(12, 24))
    first = seal(KEY, NONCE, b"alpha", AAD, 16)
    second = seal(KEY, second_nonce, b"beta", AAD, 16)
    items = [
        {"key": KEY, "nonce": NONCE, "ct": first["ct"], "aad": AAD, "tag_len": 16},
        {"key": KEY, "nonce": second_nonce, "ct": second["ct"], "aad": AAD, "tag_len": 16},
    ]
    assert batch_open(items) == [b"alpha", b"beta"]