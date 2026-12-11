"""Ablage des Relays: SQLite für Metadaten, Dateien unter <data>/cache.

In der Datenbank steht von jedem Token nur der SHA-256-Hash. Wer die Datenbank
liest, kann damit weder hochladen noch herunterladen.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def new_token() -> str:
    # 32 Byte Zufall, URL-sicher (43 Zeichen)
    return secrets.token_urlsafe(32)


def kurz(token: str) -> str:
    """Token fürs Log: nur die ersten 8 Zeichen."""
    return token[:8] + "…"


@dataclass
class Eintrag:
    id: str
    filename: str
    mime_type: str | None
    status: str  # wartet | bereit | abgelaufen
    size: int | None
    sha256: str | None
    created_at: float
    upload_expires_at: float
    download_expires_at: float | None
    max_downloads: int
    downloads: int
    quelle: str  # claude | intern:<dienst>

    @property
    def pfad_name(self) -> str:
        return self.id


SCHEMA = """
CREATE TABLE IF NOT EXISTS dateien (
    id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    mime_type TEXT,
    status TEXT NOT NULL,
    size INTEGER,
    sha256 TEXT,
    created_at REAL NOT NULL,
    upload_hash TEXT UNIQUE,
    upload_expires_at REAL NOT NULL,
    download_hash TEXT UNIQUE,
    download_expires_at REAL,
    max_downloads INTEGER NOT NULL,
    downloads INTEGER NOT NULL DEFAULT 0,
    quelle TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dateien_status ON dateien(status);
"""

_SPALTEN = (
    "id, filename, mime_type, status, size, sha256, created_at, upload_expires_at, "
    "download_expires_at, max_downloads, downloads, quelle"
)


class Store:
    def __init__(self, data_dir: str | os.PathLike[str]) -> None:
        self.data_dir = Path(data_dir)
        self.cache_dir = self.data_dir / "cache"
        self.tmp_dir = self.cache_dir / ".tmp"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.tmp_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.data_dir / "relay.db", check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)
        self._db.commit()

    # -- Hilfen -----------------------------------------------------------

    def _row(self, row: tuple | None) -> Eintrag | None:
        return Eintrag(*row) if row else None

    def datei_pfad(self, eintrag_id: str) -> Path:
        return self.cache_dir / eintrag_id

    def anzahl_aktiv(self) -> int:
        with self._lock:
            (n,) = self._db.execute(
                "SELECT COUNT(*) FROM dateien WHERE status IN ('wartet','bereit')"
            ).fetchone()
        return int(n)

    # -- Anlegen ----------------------------------------------------------

    def upload_anlegen(
        self,
        filename: str,
        mime_type: str | None,
        max_downloads: int,
        upload_ttl: int,
        quelle: str = "claude",
    ) -> tuple[Eintrag, str]:
        """Legt einen wartenden Eintrag an und liefert das Upload-Token."""
        token = new_token()
        jetzt = time.time()
        eintrag_id = uuid.uuid4().hex
        with self._lock:
            self._db.execute(
                "INSERT INTO dateien (id, filename, mime_type, status, created_at, upload_hash,"
                " upload_expires_at, max_downloads, quelle) VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    eintrag_id,
                    filename,
                    mime_type,
                    "wartet",
                    jetzt,
                    token_hash(token),
                    jetzt + upload_ttl,
                    max_downloads,
                    quelle,
                ),
            )
            self._db.commit()
        eintrag = self.holen(eintrag_id)
        assert eintrag is not None
        return eintrag, token

    def holen(self, eintrag_id: str) -> Eintrag | None:
        with self._lock:
            row = self._db.execute(
                f"SELECT {_SPALTEN} FROM dateien WHERE id = ?", (eintrag_id,)
            ).fetchone()
        return self._row(row)

    def per_upload_token(self, token: str) -> Eintrag | None:
        with self._lock:
            row = self._db.execute(
                f"SELECT {_SPALTEN} FROM dateien WHERE upload_hash = ?", (token_hash(token),)
            ).fetchone()
        return self._row(row)

    def per_download_token(self, token: str) -> Eintrag | None:
        with self._lock:
            row = self._db.execute(
                f"SELECT {_SPALTEN} FROM dateien WHERE download_hash = ?", (token_hash(token),)
            ).fetchone()
        return self._row(row)

    def upload_abschliessen(
        self,
        eintrag_id: str,
        tmp_pfad: Path,
        mime_type: str,
        size: int,
        sha256: str,
        download_ttl: int,
    ) -> str | None:
        """Verschiebt die Datei an ihren Platz, verbraucht das Upload-Token und
        liefert das Download-Token. None, wenn der Eintrag inzwischen nicht mehr
        wartet (z. B. paralleler Upload mit demselben Token)."""
        download_token = new_token()
        with self._lock:
            cur = self._db.execute(
                "UPDATE dateien SET status='bereit', upload_hash=NULL, mime_type=?, size=?,"
                " sha256=?, download_hash=?, download_expires_at=? WHERE id=? AND status='wartet'",
                (
                    mime_type,
                    size,
                    sha256,
                    token_hash(download_token),
                    time.time() + download_ttl,
                    eintrag_id,
                ),
            )
            if cur.rowcount != 1:
                self._db.rollback()
                return None
            os.replace(tmp_pfad, self.datei_pfad(eintrag_id))
            self._db.commit()
        return download_token

    def download_zaehlen(self, eintrag_id: str) -> int:
        """Erhöht den Zähler nach einem vollständigen Abruf und liefert die
        verbleibenden Abrufe. Bei 0 wird die Datei gelöscht."""
        with self._lock:
            self._db.execute(
                "UPDATE dateien SET downloads = downloads + 1 WHERE id = ?", (eintrag_id,)
            )
            row = self._db.execute(
                "SELECT max_downloads - downloads FROM dateien WHERE id = ?", (eintrag_id,)
            ).fetchone()
            rest = int(row[0]) if row else 0
            if rest <= 0:
                self._db.execute(
                    "UPDATE dateien SET status='abgelaufen', download_hash=NULL WHERE id = ?",
                    (eintrag_id,),
                )
            self._db.commit()
        if rest <= 0:
            self.datei_pfad(eintrag_id).unlink(missing_ok=True)
        return rest

    # -- Aufräumen --------------------------------------------------------

    def aufraeumen(self, behalten_sekunden: int = 7 * 24 * 3600) -> int:
        """Löscht abgelaufene Dateien, verwaiste Temp-Dateien und alte
        Metadaten. Liefert die Zahl gelöschter Dateien."""
        jetzt = time.time()
        geloescht = 0
        with self._lock:
            abgelaufen = self._db.execute(
                "SELECT id FROM dateien WHERE (status='wartet' AND upload_expires_at < ?)"
                " OR (status='bereit' AND download_expires_at < ?)",
                (jetzt, jetzt),
            ).fetchall()
            for (eintrag_id,) in abgelaufen:
                self._db.execute(
                    "UPDATE dateien SET status='abgelaufen', upload_hash=NULL,"
                    " download_hash=NULL WHERE id=?",
                    (eintrag_id,),
                )
            self._db.execute(
                "DELETE FROM dateien WHERE status='abgelaufen' AND created_at < ?",
                (jetzt - behalten_sekunden,),
            )
            self._db.commit()
            aktiv = {
                r[0]
                for r in self._db.execute("SELECT id FROM dateien WHERE status='bereit'").fetchall()
            }
        for datei in self.cache_dir.iterdir():
            if datei.is_file() and datei.name not in aktiv:
                datei.unlink(missing_ok=True)
                geloescht += 1
        for datei in self.tmp_dir.iterdir():
            # Temp-Dateien laufender Uploads sind jünger als eine Stunde
            if datei.is_file() and datei.stat().st_mtime < jetzt - 3600:
                datei.unlink(missing_ok=True)
        return geloescht
