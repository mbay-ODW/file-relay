"""Checks on an OIDC introspection response (RFC 7662) beyond ``active``.

``active: true`` only says that the issuer knows the token. Without a look at
``client_id`` a token that was issued to any other client of the same issuer
would be accepted here as well. This module binds accepted tokens to the
clients this server is meant for.

Kept free of framework imports so it can be tested on its own.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

# Opaque token prefixes that are never access tokens (refresh tokens,
# authorization codes). Rejected before the issuer is asked at all.
_NON_ACCESS_PREFIXES = ("authelia_rt_", "authelia_ac_")

_ACCESS_TOKEN_USES = {"access_token", "access"}


def allowed_client_ids(own_client_id: str, configured: str = "") -> frozenset[str]:
    """Client ids whose tokens are accepted.

    ``configured`` is a comma separated list (``OIDC_ALLOWED_CLIENT_IDS``).
    Empty means: only the server's own client.
    """
    ids = {part.strip() for part in configured.split(",") if part.strip()}
    if not ids and own_client_id.strip():
        ids = {own_client_id.strip()}
    return frozenset(ids)


def looks_like_non_access_token(token: str) -> bool:
    return token.startswith(_NON_ACCESS_PREFIXES)


def check_introspection(
    data: Any, allowed: frozenset[str]
) -> tuple[bool, str]:
    """Decide on an introspection response. Returns ``(ok, reason)``.

    Fails closed: anything missing or of an unexpected type is a denial.
    """
    if not isinstance(data, Mapping):
        return False, "malformed response"
    if data.get("active") is not True:
        return False, "token not active"
    token_use = data.get("token_use")
    if token_use is not None and token_use not in _ACCESS_TOKEN_USES:
        return False, "not an access token"
    client_id = data.get("client_id")
    if not isinstance(client_id, str) or not client_id:
        return False, "no client_id in response"
    if not allowed:
        return False, "no allowed client configured"
    if client_id not in allowed:
        return False, f"foreign client {client_id!r}"
    return True, "ok"
