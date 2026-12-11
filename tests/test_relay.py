import io
import json
import time
import zipfile

from conftest import API_KEY, INTERN

PDF = b"%PDF-1.7\n" + b"x" * 2000 + b"\n%%EOF\n"


def mcp(client, base, name, args):
    h = {
        "Authorization": f"Bearer {API_KEY}",
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    init = client.post(
        f"{base}/mcp",
        headers=h,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "t", "version": "1"},
            },
        },
    )
    assert init.status_code == 200, init.text
    sid = init.headers.get("mcp-session-id")
    if sid:
        h["Mcp-Session-Id"] = sid
    client.post(
        f"{base}/mcp", headers=h, json={"jsonrpc": "2.0", "method": "notifications/initialized"}
    )
    r = client.post(
        f"{base}/mcp",
        headers=h,
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        },
    )
    assert r.status_code == 200, r.text
    res = r.json()["result"]
    return res, json.loads(res["content"][0]["text"]) if not res.get("isError") else res


def test_mcp_ohne_token_401(relay_server, client):
    r = client.post(f"{relay_server['base']}/mcp", json={})
    assert r.status_code == 401
    assert "www-authenticate" not in r.headers


def test_kompletter_ablauf(relay_server, client):
    base = relay_server["base"]
    _, link = mcp(client, base, "relay_upload_link", {"filename": "Rechnung März.pdf"})
    up = client.put(link["upload_url"], content=PDF)
    assert up.status_code == 201, up.text
    body = up.json()
    assert body["mime_type"] == "application/pdf"
    url = body["download_url"]

    # HEAD zählt nicht
    assert client.head(url).status_code == 200
    r = client.get(url)
    assert r.status_code == 200
    assert r.content == PDF
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "sandbox" in r.headers["content-security-policy"]
    assert r.headers["content-disposition"].startswith("attachment;")
    # zweiter Abruf: weg
    assert client.get(url).status_code == 404

    _, st = mcp(client, base, "relay_status", {"upload_id": link["upload_id"]})
    assert st["downloads"] == 1 and st["status"] == "abgelaufen"

    # Upload-Token ist verbraucht
    assert client.put(link["upload_url"], content=PDF).status_code == 404


def test_max_downloads_3(relay_server, client):
    base = relay_server["base"]
    _, link = mcp(client, base, "relay_upload_link", {"filename": "a.pdf", "max_downloads": 3})
    url = client.put(link["upload_url"], content=PDF).json()["download_url"]
    for _ in range(3):
        assert client.get(url).status_code == 200
    assert client.get(url).status_code == 404


def test_html_und_svg_abgewiesen_token_bleibt(relay_server, client):
    base = relay_server["base"]
    _, link = mcp(client, base, "relay_upload_link", {"filename": "x.svg"})
    r = client.put(
        link["upload_url"],
        content=b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
    )
    assert r.status_code == 415
    r = client.put(link["upload_url"], content=b"<!DOCTYPE html><html></html>")
    assert r.status_code == 415
    # Token nicht verbraucht: richtige Datei geht danach
    assert client.put(link["upload_url"], content=PDF).status_code == 201


def test_zu_gross(relay_server, client):
    base = relay_server["base"]
    _, link = mcp(client, base, "relay_upload_link", {"filename": "gross.pdf"})
    r = client.put(link["upload_url"], content=b"%PDF-" + b"0" * (1024 * 1024 + 10))
    assert r.status_code == 413


def test_office_erkannt(relay_server, client):
    base = relay_server["base"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", "<w:document/>")
    _, link = mcp(client, base, "relay_upload_link", {"filename": "brief.docx"})
    r = client.put(link["upload_url"], content=buf.getvalue())
    assert r.status_code == 201
    assert "wordprocessingml" in r.json()["mime_type"]


def test_intern_ablegen(relay_server, client):
    base = relay_server["base"]
    url = f"{base}/intern/ablegen?filename=Bescheid.pdf&quelle=mail-mcp"
    assert client.post(url, content=PDF).status_code == 401
    # Über Traefik (X-Forwarded-For) nie erreichbar
    r = client.post(
        url,
        content=PDF,
        headers={"Authorization": f"Bearer {INTERN}", "X-Forwarded-For": "1.2.3.4"},
    )
    assert r.status_code == 404
    r = client.post(url, content=PDF, headers={"Authorization": f"Bearer {INTERN}"})
    assert r.status_code == 201, r.text
    assert client.get(r.json()["download_url"]).content == PDF


def test_relay_voll(relay_server, client):
    base = relay_server["base"]
    for i in range(5):
        mcp(client, base, "relay_upload_link", {"filename": f"{i}.pdf"})
    res, _ = mcp(client, base, "relay_upload_link", {"filename": "zuviel.pdf"})
    assert res["isError"]


def test_aufraeumen(relay_server, client):
    relay = relay_server["app"].state.relay
    base = relay_server["base"]
    _, link = mcp(client, base, "relay_upload_link", {"filename": "a.pdf"})
    url = client.put(link["upload_url"], content=PDF).json()["download_url"]
    relay.store._db.execute("UPDATE dateien SET download_expires_at = ?", (time.time() - 1,))
    relay.store._db.commit()
    assert relay.store.aufraeumen() == 1
    assert client.get(url).status_code == 404


def test_dateiname_bereinigt(relay_server, client):
    base = relay_server["base"]
    _, link = mcp(client, base, "relay_upload_link", {"filename": '../../etc/passwd".pdf'})
    body = client.put(link["upload_url"], content=PDF).json()
    assert body["filename"] == "passwd.pdf"


def test_discovery_ohne_issuer_aus(relay_server, client):
    r = client.get(f"{relay_server['base']}/.well-known/oauth-protected-resource")
    assert r.status_code == 404
