"""Tests for the public-IP disclosure boundary."""

import pytest

from intelligence.validation import InvalidPublicIP, validate_public_ip


@pytest.mark.parametrize(
    "value",
    [
        "10.0.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "224.0.0.1",
        "0.0.0.0",
        "192.0.2.1",
        "2001:db8::1",
        "::1",
        "fe80::1",
        "ff02::1",
        "::",
        "::ffff:10.0.0.1",
        "example.com",
        "https://8.8.8.8",
        "8.8.8.8/32",
        "8.8.8.8:443",
        "fe80::1%12",
        "8.8.8.8 " + ("x" * 120),
    ],
)
def test_nonpublic_and_non_ip_values_are_rejected(value: str) -> None:
    """No local, reserved, host, URL, range, or scoped value crosses the boundary."""
    with pytest.raises(InvalidPublicIP):
        validate_public_ip(value)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("8.8.8.8", "8.8.8.8"),
        ("2001:4860:4860::8888", "2001:4860:4860::8888"),
        ("::ffff:8.8.8.8", "8.8.8.8"),
    ],
)
def test_public_values_are_canonicalized(value: str, expected: str) -> None:
    """Public IPv4, IPv6, and mapped-public IPv4 values normalize safely."""
    assert validate_public_ip(value) == expected


def test_oversized_and_non_string_values_are_rejected() -> None:
    """Length is bounded before address parsing and arbitrary objects are refused."""
    with pytest.raises(InvalidPublicIP):
        validate_public_ip("1" * 129)
    with pytest.raises(InvalidPublicIP):
        validate_public_ip(8)  # type: ignore[arg-type]
