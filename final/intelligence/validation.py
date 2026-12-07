"""Public-IP validation at the external disclosure boundary."""

from __future__ import annotations

import ipaddress


MAX_IP_INPUT_LENGTH = 128


class InvalidPublicIP(ValueError):
    """Raised when input is not eligible for external intelligence lookup."""


def validate_public_ip(value: str) -> str:
    """Return a canonical public IP or reject it without DNS resolution.

    IPv4-mapped IPv6 values are reduced to their mapped IPv4 address before
    public checks, so private mapped addresses cannot bypass the boundary.
    """
    if not isinstance(value, str) or not value or len(value) > MAX_IP_INPUT_LENGTH:
        raise InvalidPublicIP("IP address is invalid or too long.")
    if value != value.strip() or any(character.isspace() for character in value):
        raise InvalidPublicIP("IP address is invalid.")
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise InvalidPublicIP("IP address is invalid.") from None

    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped

    if (
        not address.is_global
        or address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
    ):
        raise InvalidPublicIP("IP address is not eligible for public intelligence lookup.")
    return str(address)
