"""File-Relay: Einmal-Links für Dateien zwischen Claude und den MCP-Servern.

Öffentliche Pfade (über Traefik):
  POST /mcp, /sse        MCP (Bearer MCP_API_KEY oder OAuth über Authelia)
  PUT  /u/<token>        Upload, Body = Datei, Token 10 min, einmalig
  GET|HEAD /f/<token>/<name>   Download, 60 min, Standard 1 Abruf

Nur im Docker-Netz (Traefik leitet den Pfad nicht weiter):
  POST /intern/ablegen   Quell-MCPs legen eine Datei ab und bekommen einen Link
  GET  /healthz
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
import os
import threading
import time
import uuid
from collections import deque
from collections.abc import AsyncIterator
from pathlib import Path
from urllib.parse import quote

import httpx
import jsonschema
from mcp.server import Server, ServerRequestContext
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
    Tool,
)
from starlette.applications import Starlette
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from . import sniff
from .config import Config
from .oidc_guard import check_introspection, looks_like_non_access_token
from .store import Eintrag, Store, kurz

log = logging.getLogger("file_relay")

CHUNK = 256 * 1024


class Limiter:
    """Gleitendes Fenster über 60 Sekunden, global je Art."""

    def __init__(self, pro_minute: int) -> None:
        self.pro_minute = pro_minute
        self._zeiten: deque[float] = deque()
        self._lock = threading.Lock()

    def erlaubt(self) -> bool:
        jetzt = time.monotonic()
        with self._lock:
            while self._zeiten and self._zeiten[0] < jetzt - 60:
                self._zeiten.popleft()
            if len(self._zeiten) >= self.pro_minute:
                return False
            self._zeiten.append(jetzt)
            return True


def _sicherheits_header(extra: dict[str, str] | None = None) -> dict[str, str]:
    h = {
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "sandbox; default-src 'none'",
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "X-Robots-Tag": "noindex, nofollow",
    }
    if extra:
        h.update(extra)
    return h


def _fehler(status: int, text: str) -> JSONResponse:
    return JSONResponse({"error": text}, status_code=status, headers=_sicherheits_header())


def _disposition(name: str) -> str:
    ascii_name = name.encode("ascii", "replace").decode().replace("?", "_")
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(name)}"


class Relay:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.store = Store(cfg.data_dir)
        self.upload_limit = Limiter(cfg.uploads_pro_minute)
        self.download_limit = Limiter(cfg.downloads_pro_minute)

    # -- gemeinsame Bausteine --------------------------------------------

    def _max_downloads(self, wert: int | None) -> int:
        if wert is None:
            return 1
        return max(1, min(int(wert), self.cfg.max_downloads_max))

    def download_url(self, token: str, filename: str) -> str:
        return f"{self.cfg.public_url}/f/{token}/{quote(filename)}"

    def upload_link(
        self, filename: str, mime_type: str | None = None, max_downloads: int | None = None
    ) -> dict:
        if self.store.anzahl_aktiv() >= self.cfg.max_dateien:
            raise RuntimeError(
                f"Relay ist voll ({self.cfg.max_dateien} Dateien). Später erneut versuchen."
            )
        name = sniff.sicherer_dateiname(filename)
        eintrag, token = self.store.upload_anlegen(
            name, mime_type, self._max_downloads(max_downloads), self.cfg.upload_ttl
        )
        log.info("Upload-Link angelegt id=%s token=%s datei=%s", eintrag.id, kurz(token), name)
        return {
            "upload_id": eintrag.id,
            "upload_url": f"{self.cfg.public_url}/u/{token}",
            "method": "PUT",
            "expires_in_seconds": self.cfg.upload_ttl,
            "max_bytes": self.cfg.max_bytes,
            "max_downloads": eintrag.max_downloads,
            "hinweis": (
                'Hochladen mit: curl --fail-with-body -T <datei> "<upload_url>". '
                "Die Antwort enthält die download_url für den Ziel-MCP."
            ),
        }

    def status(self, upload_id: str) -> dict:
        e = self.store.holen(upload_id)
        if e is None:
            raise ValueError("Unbekannte upload_id")
        return self._status_dict(e)

    @staticmethod
    def _status_dict(e: Eintrag) -> dict:
        jetzt = time.time()
        d = {
            "upload_id": e.id,
            "filename": e.filename,
            "status": e.status,
            "hochgeladen": e.status != "wartet" and e.size is not None,
            "size_bytes": e.size,
            "mime_type": e.mime_type,
            "sha256": e.sha256,
            "downloads": e.downloads,
            "max_downloads": e.max_downloads,
            "quelle": e.quelle,
        }
        if e.status == "wartet":
            d["upload_expires_in_seconds"] = max(0, int(e.upload_expires_at - jetzt))
        if e.status == "bereit" and e.download_expires_at:
            d["download_expires_in_seconds"] = max(0, int(e.download_expires_at - jetzt))
        return d

    async def datei_annehmen(
        self, eintrag: Eintrag, chunks: AsyncIterator[bytes], download_ttl: int | None = None
    ) -> tuple[int, dict]:
        """Schreibt den Body in eine Temp-Datei, prüft Größe und Typ und gibt
        die Datei frei. Bei Fehlern bleibt das Upload-Token gültig."""
        tmp = self.store.tmp_dir / uuid.uuid4().hex
        h = hashlib.sha256()
        groesse = 0
        kopf = b""
        try:
            with open(tmp, "wb") as f:
                async for chunk in chunks:
                    if not chunk:
                        continue
                    groesse += len(chunk)
                    if groesse > self.cfg.max_bytes:
                        return 413, {
                            "error": f"Datei größer als {self.cfg.max_bytes // (1024 * 1024)} MB"
                        }
                    if len(kopf) < sniff.KOPF_BYTES:
                        kopf += chunk[: sniff.KOPF_BYTES - len(kopf)]
                    h.update(chunk)
                    f.write(chunk)
            if groesse == 0:
                return 400, {"error": "Leerer Upload"}
            try:
                mime = sniff.erkennen(kopf, eintrag.filename, str(tmp))
            except sniff.NichtErlaubt as e:
                return 415, {"error": str(e)}
            ttl = min(download_ttl or self.cfg.download_ttl, self.cfg.download_ttl_max)
            token = self.store.upload_abschliessen(
                eintrag.id, tmp, mime, groesse, h.hexdigest(), ttl
            )
            if token is None:
                return 409, {"error": "Upload-Token wurde bereits verwendet"}
            log.info(
                "Upload fertig id=%s größe=%d typ=%s quelle=%s",
                eintrag.id,
                groesse,
                mime,
                eintrag.quelle,
            )
            return 201, {
                "upload_id": eintrag.id,
                "download_url": self.download_url(token, eintrag.filename),
                "filename": eintrag.filename,
                "mime_type": mime,
                "size_bytes": groesse,
                "sha256": h.hexdigest(),
                "expires_in_seconds": ttl,
                "max_downloads": eintrag.max_downloads,
            }
        finally:
            tmp.unlink(missing_ok=True)

    # -- HTTP: Upload ------------------------------------------------------

    async def http_upload(self, request: Request) -> Response:
        token = request.path_params["token"]
        if not self.upload_limit.erlaubt():
            return _fehler(429, "Zu viele Uploads, bitte kurz warten")
        e = self.store.per_upload_token(token)
        if e is None or e.status != "wartet" or e.upload_expires_at < time.time():
            log.info("Upload abgewiesen token=%s", kurz(token))
            return _fehler(404, "Upload-Link unbekannt, verbraucht oder abgelaufen")
        laenge = request.headers.get("content-length")
        if laenge and laenge.isdigit() and int(laenge) > self.cfg.max_bytes:
            return _fehler(413, f"Datei größer als {self.cfg.max_bytes // (1024 * 1024)} MB")
        ctype = request.headers.get("content-type", "")
        if ctype.startswith("multipart/"):
            return _fehler(400, "Bitte die Datei als Body senden (curl -T), nicht als Formular")
        try:
            status, body = await self.datei_annehmen(e, request.stream())
        except ClientDisconnect:
            log.info("Upload abgebrochen id=%s (Token bleibt gültig)", e.id)
            return Response(status_code=400)
        return JSONResponse(body, status_code=status, headers=_sicherheits_header())

    # -- HTTP: Download ----------------------------------------------------

    async def http_download(self, request: Request) -> Response:
        token = request.path_params["token"]
        if request.method == "GET" and not self.download_limit.erlaubt():
            return _fehler(429, "Zu viele Abrufe, bitte kurz warten")
        e = self.store.per_download_token(token)
        jetzt = time.time()
        if (
            e is None
            or e.status != "bereit"
            or (e.download_expires_at or 0) < jetzt
            or e.downloads >= e.max_downloads
        ):
            log.info("Download abgewiesen token=%s", kurz(token))
            return _fehler(404, "Link unbekannt, verbraucht oder abgelaufen")
        pfad = self.store.datei_pfad(e.id)
        if not pfad.exists():
            return _fehler(404, "Datei nicht mehr vorhanden")
        header = _sicherheits_header(
            {
                "Content-Disposition": _disposition(e.filename),
                "Content-Length": str(e.size or pfad.stat().st_size),
                "X-Relay-Sha256": e.sha256 or "",
            }
        )
        mime = e.mime_type or "application/octet-stream"
        if request.method == "HEAD":
            return Response(status_code=200, headers=header, media_type=mime)

        relay = self

        async def senden() -> AsyncIterator[bytes]:
            with open(pfad, "rb") as f:
                while True:
                    chunk = await asyncio.to_thread(f.read, CHUNK)
                    if not chunk:
                        break
                    yield chunk
            # Erst hier ist der letzte Block ausgeliefert: jetzt zählen.
            rest = relay.store.download_zaehlen(e.id)
            log.info("Download fertig id=%s verbleibend=%d", e.id, rest)

        return StreamingResponse(senden(), headers=header, media_type=mime)

    # -- HTTP: intern ------------------------------------------------------

    async def http_intern_ablegen(self, request: Request) -> Response:
        if not self.cfg.intern_token:
            return _fehler(404, "Nicht gefunden")
        # Über Traefik kommende Anfragen tragen X-Forwarded-*; intern nie.
        if request.headers.get("x-forwarded-host") or request.headers.get("x-forwarded-for"):
            return _fehler(404, "Nicht gefunden")
        auth = request.headers.get("authorization", "")
        if not hmac.compare_digest(auth, f"Bearer {self.cfg.intern_token}"):
            return _fehler(401, "Unauthorized")
        filename = request.query_params.get("filename", "")
        if not filename:
            return _fehler(400, "filename fehlt")
        quelle = (
            "intern:"
            + sniff.sicherer_dateiname(request.query_params.get("quelle", "unbekannt"))[:40]
        )
        try:
            max_dl = self._max_downloads(int(request.query_params.get("max_downloads", "1")))
            ttl = int(request.query_params.get("ttl", str(self.cfg.download_ttl)))
        except ValueError:
            return _fehler(400, "max_downloads und ttl müssen Zahlen sein")
        if self.store.anzahl_aktiv() >= self.cfg.max_dateien:
            return _fehler(503, "Relay ist voll")
        e, _token = self.store.upload_anlegen(
            sniff.sicherer_dateiname(filename),
            request.headers.get("content-type"),
            max_dl,
            self.cfg.upload_ttl,
            quelle=quelle,
        )
        try:
            status, body = await self.datei_annehmen(e, request.stream(), download_ttl=ttl)
        except ClientDisconnect:
            return Response(status_code=400)
        return JSONResponse(body, status_code=status)

    async def http_health(self, request: Request) -> Response:
        return JSONResponse({"ok": True, "aktiv": self.store.anzahl_aktiv()})


# ---------------------------------------------------------------------------
# MCP
# ---------------------------------------------------------------------------

TOOLS = [
    Tool(
        name="relay_upload_link",
        description=(
            "Einmal-Upload-Link für eine Datei, die in Claudes Sandbox liegt (z. B. erzeugtes "
            "PDF, umbenannter Scan). Ablauf: 1) dieses Tool aufrufen, 2) in der Sandbox "
            'hochladen: curl --fail-with-body -T <datei> "<upload_url>", 3) die download_url '
            "aus der Antwort an den Ziel-MCP geben (Paperless post_document url, Mail "
            "attach_from url, Nextcloud upload_from_url, HERO source_url, WhatsApp "
            "send_file media_url). Der Upload-Link gilt 10 Minuten und einmal, der "
            "Download-Link 60 Minuten für max_downloads Abrufe (Standard 1). Liegt die Datei "
            "schon in einem System (Mail-Anhang, Paperless, Nextcloud, WhatsApp), liefert "
            "dessen MCP selbst einen Link, dann ist dieses Tool nicht nötig. Büro- und "
            "Privatdokumente nicht vermischen: der Relay trennt sie nicht."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "filename": {"type": "string", "description": "Dateiname inkl. Endung"},
                "mime_type": {"type": "string", "description": "Optional, nur als Hinweis"},
                "max_downloads": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 3,
                    "description": "Abrufe des Download-Links (1–3, Standard 1). 2–3 nur für "
                    "Server, die vor dem Abruf testen.",
                },
            },
            "required": ["filename"],
            "additionalProperties": False,
        },
    ),
    Tool(
        name="relay_status",
        description="Zeigt, ob eine Datei hochgeladen ist und wie oft sie abgerufen wurde.",
        input_schema={
            "type": "object",
            "properties": {"upload_id": {"type": "string"}},
            "required": ["upload_id"],
            "additionalProperties": False,
        },
    ),
]


def build_mcp(relay: Relay) -> Server:
    async def list_tools(
        ctx: ServerRequestContext, params: PaginatedRequestParams | None
    ) -> ListToolsResult:
        return ListToolsResult(tools=TOOLS)

    async def call_tool(ctx: ServerRequestContext, params: CallToolRequestParams) -> CallToolResult:
        args = params.arguments or {}
        tool = next((t for t in TOOLS if t.name == params.name), None)
        if tool is None:
            return _err(f"Unbekanntes Tool: {params.name}")
        try:
            jsonschema.validate(args, tool.input_schema)
        except jsonschema.ValidationError as e:
            return _err(f"Ungültige Eingabe: {e.message}")
        try:
            if params.name == "relay_upload_link":
                out = relay.upload_link(
                    args["filename"], args.get("mime_type"), args.get("max_downloads")
                )
            else:
                out = relay.status(args["upload_id"])
        except Exception as e:  # noqa: BLE001
            return _err(str(e))
        return CallToolResult(
            content=[TextContent(type="text", text=json.dumps(out, ensure_ascii=False, indent=2))],
            is_error=False,
        )

    return Server("file-relay", on_list_tools=list_tools, on_call_tool=call_tool)


def _err(text: str) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)


# ---------------------------------------------------------------------------
# Auth für /mcp (gleich wie die übrigen MCPs: statischer Bearer oder Authelia)
# ---------------------------------------------------------------------------


async def _is_authorized(cfg: Config, request: Request) -> tuple[bool, str | None]:
    auth = request.headers.get("Authorization", "")
    if not auth:
        return False, "no_header"
    # Ein leerer MCP_API_KEY darf nie passen
    if cfg.mcp_api_key and hmac.compare_digest(auth, f"Bearer {cfg.mcp_api_key}"):
        return True, None
    if not auth.startswith("Bearer ") or not cfg.oidc_vollstaendig:
        return False, "invalid_token"
    token = auth[7:]
    if looks_like_non_access_token(token):
        log.warning("Zugriff abgelehnt: kein Access-Token")
        return False, "invalid_token"
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                cfg.oidc_introspection_url,
                data={"token": token, "token_type_hint": "access_token"},
                auth=(cfg.oidc_client_id, cfg.oidc_client_secret),
                timeout=5.0,
            )
        if resp.status_code != 200:
            log.warning("Zugriff abgelehnt: Introspection HTTP %s", resp.status_code)
            return False, "invalid_token"
        ok, grund = check_introspection(resp.json(), cfg.erlaubte_clients)
        if ok:
            return True, None
        log.warning("Zugriff abgelehnt: %s", grund)
    except Exception as e:  # noqa: BLE001
        log.error("Introspection fehlgeschlagen: %s", e)
    return False, "invalid_token"


def _unauthorized(reason: str | None) -> Response:
    # Ohne Token kein WWW-Authenticate, sonst startet claude.ai die
    # OAuth-Erkennung über /.well-known nicht (siehe mail-mcp).
    if reason == "invalid_token":
        return Response(
            "Unauthorized",
            status_code=401,
            headers={
                "WWW-Authenticate": 'Bearer realm="file-relay", error="invalid_token", '
                'error_description="The access token expired or is invalid"'
            },
        )
    return Response("Unauthorized", status_code=401)


class _AlreadySent(Response):
    def __init__(self) -> None:
        super().__init__(content=b"", status_code=200)

    async def __call__(self, scope, receive, send):  # noqa: D401
        return


def create_app(cfg: Config | None = None) -> Starlette:
    cfg = cfg or Config.from_env()
    if not cfg.mcp_api_key and not cfg.oidc_vollstaendig:
        raise RuntimeError(
            "Keine Authentifizierung konfiguriert: MCP_API_KEY oder OIDC_INTROSPECTION_URL, "
            "OIDC_CLIENT_ID und OIDC_CLIENT_SECRET setzen"
        )
    relay = Relay(cfg)
    mcp_server = build_mcp(relay)
    session_manager = StreamableHTTPSessionManager(app=mcp_server, json_response=True)

    async def handle_mcp(request: Request) -> Response:
        ok, reason = await _is_authorized(cfg, request)
        if not ok:
            return _unauthorized(reason)
        await session_manager.handle_request(request.scope, request.receive, request._send)
        return _AlreadySent()

    async def aufraeumen_schleife() -> None:
        while True:
            try:
                n = await asyncio.to_thread(relay.store.aufraeumen)
                if n:
                    log.info("Aufgeräumt: %d Dateien gelöscht", n)
            except Exception:  # noqa: BLE001
                log.exception("Aufräumen fehlgeschlagen")
            await asyncio.sleep(cfg.aufraeumen_sekunden)

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        aufgabe = asyncio.create_task(aufraeumen_schleife())
        async with session_manager.run():
            yield
        aufgabe.cancel()

    async def protected_resource(request: Request) -> Response:
        return JSONResponse(
            {
                "resource": cfg.mcp_server_url or cfg.public_url,
                "authorization_servers": [cfg.oauth_issuer],
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["openid", "profile", "email"],
            }
        )

    async def authorization_server(request: Request) -> Response:
        i = cfg.oauth_issuer
        return JSONResponse(
            {
                "issuer": i,
                "authorization_endpoint": f"{i}/api/oidc/authorization",
                "token_endpoint": f"{i}/api/oidc/token",
                "jwks_uri": f"{i}/jwks.json",
                "introspection_endpoint": f"{i}/api/oidc/introspection",
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "scopes_supported": ["openid", "profile", "email"],
            }
        )

    discovery = []
    if cfg.oauth_issuer:
        discovery = [
            Route("/.well-known/oauth-protected-resource", protected_resource),
            Route("/.well-known/oauth-protected-resource/mcp", protected_resource),
            Route("/.well-known/oauth-authorization-server", authorization_server),
        ]

    app = Starlette(
        routes=discovery
        + [
            Route("/mcp", handle_mcp, methods=["POST", "GET", "DELETE"]),
            Route("/sse", handle_mcp, methods=["POST"]),
            Route("/u/{token}", relay.http_upload, methods=["PUT", "POST"]),
            Route("/f/{token}/{name:path}", relay.http_download, methods=["GET", "HEAD"]),
            Route("/intern/ablegen", relay.http_intern_ablegen, methods=["POST"]),
            Route("/healthz", relay.http_health, methods=["GET"]),
        ],
        lifespan=lifespan,
    )
    app.state.relay = relay
    return app


def run() -> None:
    import uvicorn

    logging.basicConfig(
        level=getattr(logging, os.getenv("LOG_LEVEL", "INFO").upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    # uvicorns Access-Log enthielte die vollen Tokens im Pfad
    logging.getLogger("uvicorn.access").disabled = True
    Path(os.getenv("RELAY_DATA_DIR", "/data")).mkdir(parents=True, exist_ok=True)
    uvicorn.run(
        create_app(),
        host="0.0.0.0",
        port=int(os.getenv("PORT", "8000")),
        access_log=False,
        proxy_headers=True,
        forwarded_allow_ips="*",
        timeout_keep_alive=30,
    )


if __name__ == "__main__":
    run()
