"""Tests for the RFC 6238 TOTP helper used for SoCal Gas 2FA."""
import base64

import pytest

from custom_components.socalgas.totp import (
    InvalidTotpSecret,
    normalize_secret,
    totp_code,
    totp_code_table,
)

# RFC 6238 Appendix B, SHA-1 seed "12345678901234567890" (8-digit values;
# the 6-digit code is the last six digits).
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode()
RFC_VECTORS = [
    (59, "94287082"),
    (1111111109, "07081804"),
    (1111111111, "14050471"),
    (1234567890, "89005924"),
    (2000000000, "69279037"),
    (20000000000, "65353130"),
]


@pytest.mark.parametrize("t,expected8", RFC_VECTORS)
def test_rfc6238_vectors(t, expected8):
    assert totp_code(RFC_SECRET, for_time=t) == expected8[-6:]


def test_normalize_strips_spaces_dashes_and_case():
    assert normalize_secret(" jbsw y3dp-ehpk 3pxp ") == "JBSWY3DPEHPK3PXP"


def test_unpadded_keys_work():
    # Many sites show keys without '=' padding.
    secret = RFC_SECRET.rstrip("=")
    assert totp_code(secret, for_time=59) == "287082"


@pytest.mark.parametrize("bad", ["", "   ", "not base32!", "0189"])
def test_invalid_keys_rejected(bad):
    with pytest.raises(InvalidTotpSecret):
        normalize_secret(bad)


def test_code_table_covers_previous_through_future_steps():
    table = totp_code_table(RFC_SECRET, for_time=59)  # step 1
    assert table["0"] == totp_code(RFC_SECRET, for_time=0)
    assert table["1"] == "287082"
    assert "7" in table  # ~3 minutes ahead covers a slow login
