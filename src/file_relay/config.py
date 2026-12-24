from __future__ import annotations

import os
from dataclasses import dataclass
from functools import cached_property

from .oidc_guard import allowed_client_ids


def _int(name: str, default: int) -> int:
    wert = os.getenv(name, "").strip()
    return int(wert) if wert else default


@dataclass(frozen=True)
class Config:
    public_url: str
    data_dir: str
    max_bytes: int
    upload_ttl: int
    download_ttl: int
    download_ttl_max: int
    max_downloads_max: int
    max_dateien: int
    uploads_pro_minute: int
    downloads_pro_minute: int
    aufraeumen_sekunden: int
    mcp_api_key: str
    oidc_introspection_url: str
    oidc_client_id: str
    oidc_client_secret: str
    intern_token: str
    oauth_issuer: str = ""
    mcp_server_url: str = ""
    # Kommaliste; leer = nur der eigene oidc_client_id
    oidc_allowed_client_ids: str = ""

    @cached_property
    def erlaubte_clients(self) -> frozenset[str]:
        """Clients, deren Tokens /mcp annimmt (einmal gebildet)."""
        return allowed_client_ids(self.oidc_client_id, self.oidc_allowed_client_ids)

    @property
    def oidc_vollstaendig(self) -> bool:
        return bool(
            self.oidc_introspection_url and self.oidc_client_id and self.oidc_client_secret
        )

    @classmethod
    def from_env(cls) -> Config:
        return cls(
            public_url=os.getenv("RELAY_PUBLIC_URL", "https://relay.bay-ram.de").rstrip("/"),
            data_dir=os.getenv("RELAY_DATA_DIR", "/data"),
            max_bytes=_int("RELAY_MAX_MB", 100) * 1024 * 1024,
            upload_ttl=_int("RELAY_UPLOAD_TTL", 600),
            download_ttl=_int("RELAY_DOWNLOAD_TTL", 3600),
            download_ttl_max=_int("RELAY_DOWNLOAD_TTL_MAX", 3600),
            max_downloads_max=_int("RELAY_MAX_DOWNLOADS", 3),
            max_dateien=_int("RELAY_MAX_DATEIEN", 100),
            uploads_pro_minute=_int("RELAY_UPLOADS_PRO_MINUTE", 30),
            downloads_pro_minute=_int("RELAY_DOWNLOADS_PRO_MINUTE", 120),
            aufraeumen_sekunden=_int("RELAY_AUFRAEUMEN_SEKUNDEN", 300),
            mcp_api_key=os.getenv("MCP_API_KEY", ""),
            oidc_introspection_url=os.getenv("OIDC_INTROSPECTION_URL", ""),
            oidc_client_id=os.getenv("OIDC_CLIENT_ID", ""),
            oidc_client_secret=os.getenv("OIDC_CLIENT_SECRET", ""),
            intern_token=os.getenv("RELAY_INTERN_TOKEN", ""),
            oauth_issuer=os.getenv("OAUTH_ISSUER", "").rstrip("/"),
            mcp_server_url=os.getenv("MCP_SERVER_URL", "").rstrip("/"),
            oidc_allowed_client_ids=os.getenv("OIDC_ALLOWED_CLIENT_IDS", ""),
        )
