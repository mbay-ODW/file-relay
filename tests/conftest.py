import socket
import threading
import time

import httpx
import pytest
import uvicorn

from file_relay.app import create_app
from file_relay.config import Config

API_KEY = "test-api-key"
INTERN = "test-intern-token"


def _freier_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def relay_server(tmp_path):
    port = _freier_port()
    cfg = Config(
        public_url=f"http://127.0.0.1:{port}",
        data_dir=str(tmp_path),
        max_bytes=1024 * 1024,
        upload_ttl=600,
        download_ttl=3600,
        download_ttl_max=3600,
        max_downloads_max=3,
        max_dateien=5,
        uploads_pro_minute=30,
        downloads_pro_minute=120,
        aufraeumen_sekunden=300,
        mcp_api_key=API_KEY,
        oidc_introspection_url="",
        oidc_client_id="",
        oidc_client_secret="",
        intern_token=INTERN,
    )
    app = create_app(cfg)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    for _ in range(100):
        if server.started:
            break
        time.sleep(0.05)
    yield {"base": f"http://127.0.0.1:{port}", "app": app, "cfg": cfg}
    server.should_exit = True
    t.join(timeout=5)


@pytest.fixture
def client():
    with httpx.Client(timeout=10) as c:
        yield c
