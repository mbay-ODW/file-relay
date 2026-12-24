# file-relay

Einmal-Links für Dateien zwischen Claude und den MCP-Servern auf `bay-ram.de`.

Dateien reisen nie als Base64 durch den Chat. Claude reicht nur eine URL weiter,
und der Ziel-MCP holt die Datei selbst ab.

## Wann was

| Datei liegt … | Weg |
|---|---|
| in einem System (Mail-Anhang, Paperless, Nextcloud, WhatsApp) | Der Quell-MCP legt sie selbst im Relay ab und liefert eine `download_url`. Claude gibt nur die URL an den Ziel-MCP. |
| in Claudes Sandbox oder auf dem Mac | `relay_upload_link` → `curl --fail-with-body -T datei "$upload_url"` → `download_url` an den Ziel-MCP |

Abweichend von der Vorlage (biegel24.de) bietet hier **nicht jeder Quell-MCP eine
eigene öffentliche `/files/<token>`-Route an**. Alle Quellen legen über
`/intern/ablegen` im Relay ab. Damit gibt es nur einen öffentlichen Dateipfad, eine
Token-Logik und eine Stelle für Prüfung, Limits und Aufräumen.

## Endpunkte

| Pfad | Erreichbar | Auth | Zweck |
|---|---|---|---|
| `POST /mcp` (auch `/sse`) | öffentlich | Bearer `MCP_API_KEY` (Claude Code) oder OAuth über Authelia (claude.ai) | Tools `relay_upload_link`, `relay_status` |
| `GET /.well-known/oauth-*` | öffentlich | – | OAuth-Discovery (RFC 9728/8414), wie paperless-mcp |
| `PUT /u/<token>` | öffentlich | Token | Upload, Body = Datei (kein Multipart), Token 10 min, einmalig |
| `GET`/`HEAD /f/<token>/<name>` | öffentlich | Token | Download, 60 min, Standard 1 Abruf (bis 3); `HEAD` zählt nicht |
| `POST /intern/ablegen` | nur Docker-Netz | Bearer `RELAY_INTERN_TOKEN` | Quell-MCPs legen eine Datei ab |
| `GET /healthz` | nur Docker-Netz | – | Healthcheck |

Traefik leitet `/intern` und `/healthz` nicht weiter. Zusätzlich lehnt der Dienst
`/intern` ab, sobald ein `X-Forwarded-*`-Header mitkommt.

Ein OAuth-Token gilt an `/mcp` nur, wenn die Introspection es als aktiv meldet **und**
es für den eigenen Client (`OIDC_CLIENT_ID`) ausgestellt wurde. Tokens anderer Clients
desselben Ausstellers werden mit 401 abgelehnt, ebenso Refresh-Tokens. Andere Clients
lassen sich über `OIDC_ALLOWED_CLIENT_IDS` (kommagetrennt) zulassen; eine gesetzte Liste
ersetzt den Standard, der eigene Client muss dann mit hinein. Ohne `MCP_API_KEY` und ohne
vollständige OIDC-Angaben startet der Server nicht.

## Vertrag für die MCP-Server

Alle angepassten MCPs lesen dieselben Variablen:

| Variable | Standard | Zweck |
|---|---|---|
| `RELAY_INTERN_URL` | `http://file-relay:8000` | Relay im Docker-Netz (`fe-mcp`, `link-relay-geb` oder `link-relay-privat`) |
| `RELAY_INTERN_TOKEN` (oder `_FILE`) | – | ohne Token keine Links (Tool meldet das verständlich) |
| `RELAY_PUBLIC_HOST` | `relay.bay-ram.de` | URLs auf diesen Host holt der Ziel-MCP intern über `RELAY_INTERN_URL` statt über Cloudflare |

**Quelle (Datei ablegen):**

```
POST {RELAY_INTERN_URL}/intern/ablegen?filename=<name>&quelle=<mcp-name>[&max_downloads=1..3][&ttl=<s>]
Authorization: Bearer <RELAY_INTERN_TOKEN>
Content-Type: <mime, optional>
<Body = Dateiinhalt>

→ 201 {"upload_id","download_url","filename","mime_type","size_bytes","sha256","expires_in_seconds","max_downloads"}
→ 413 zu groß · 415 Typ nicht erlaubt · 503 Relay voll · 401 Token falsch
```

**Ziel (URL abholen):**

- nur `https://`; Ausnahme: Host = `RELAY_PUBLIC_HOST`, dann
  `{RELAY_INTERN_URL}{pfad}` (http im Docker-Netz)
- für alle anderen Hosts: keine privaten/internen Adressen (SSRF-Schutz)
- Größenlimit beim Streamen prüfen, Dateiname aus `Content-Disposition`
  (`filename*` zuerst), sonst aus dem letzten Pfadsegment

## Sicherheit

- Tokens: 32 Byte Zufall, in SQLite nur als SHA-256. Upload-Token wird erst beim
  erfolgreichen Abschluss verbraucht; ein abgebrochener oder abgewiesener Upload
  lässt es gültig. Der Download zählt erst, wenn der letzte Block ausgeliefert ist.
- Inhaltsprüfung an der Signatur: PDF, JPEG, PNG, GIF, TIFF, WebP, HEIC,
  MP4/M4A, OGG, MP3, WebM, Office (OOXML, ODF, alt), ZIP, reiner Text/CSV/XML/JSON.
  HTML, SVG und Skripte werden abgewiesen. Höchstens 100 MB (`RELAY_MAX_MB`).
- Auslieferung immer als `attachment`, mit `nosniff`,
  `Content-Security-Policy: sandbox`, `no-store`, `noindex`.
- Limits: 30 Uploads und 120 Downloads pro Minute, höchstens 100 aktive Dateien.
- Logs: Tokens nur gekürzt (8 Zeichen), uvicorn-Access-Log aus.
  Traefik schreibt für den Relay-Router kein Access-Log
  (`observability.accesslogs=false`), weil in `/u/` und `/f/` das Token im Pfad steht.
- Cache im benannten Volume `file-relay-cache` (außerhalb `/mnt/apps`, also nicht
  im Backup). Aufräumen alle 5 Minuten.

## Grenzen

- Cloudflare (Free) nimmt Request-Bodies bis 100 MB an – passt zum Limit.
- Traefik-`readTimeout` (Standard 60 s): 100 MB brauchen ≈ 14 MBit/s Upload.
- Cloudflare Tunnel: der Host muss im Tunnel bzw. DNS erreichbar sein (Wildcard-Zertifikat `*.bay-ram.de` ist vorhanden).
- Büro (GEB) und privat trennt der Relay nicht. Büro-Dokumente gehören nicht in
  private Ziele.

## Betrieb

- Image: `ghcr.io/mbay-odw/file-relay:latest` (Workflow `docker.yml` bei Push auf main)
- Stack: `docker-compose.yml` (Portainer-Stack `file-relay`)
- Netze: `fe-mcp` (Traefik und alle MCPs in fe-mcp), `link-relay-geb` und
  `link-relay-privat` (internal, je Zone nur Relay + deren MCPs). Ein gemeinsames
  Netz für alle hätte die Zonen GEB und privat verbunden.
- Host: `relay.bay-ram.de` (`files.bay-ram.de` gehört dem Filebrowser)
- Secrets: `/mnt/apps/secrets/file-relay/{mcp_api_key,oidc_client_secret,intern_token}`
- Authelia-Client: `authelia/file-relay-client.yml`
- claude.ai-Connector: `https://relay.bay-ram.de/mcp`, Client-ID `file-relay`

## Entwicklung

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/python -m pytest -q     # gegen einen echten uvicorn
.venv/bin/ruff check src tests
```
