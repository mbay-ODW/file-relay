"""Dateityp an der Signatur erkennen.

Erlaubt sind Dokumente und Bilder, die in Paperless, Mail, Nextcloud, HERO und
WhatsApp vorkommen. Alles, was ein Browser als aktiven Inhalt ausführen könnte
(HTML, SVG, XML mit Skript, JavaScript), wird abgewiesen.
"""

from __future__ import annotations

import io
import zipfile

KOPF_BYTES = 8192


class NichtErlaubt(ValueError):
    pass


def _ist_text(kopf: bytes) -> bool:
    if b"\x00" in kopf:
        return False
    try:
        kopf.decode("utf-8")
    except UnicodeDecodeError as e:
        # Am Ende abgeschnittenes Mehrbyte-Zeichen ist kein Gegenbeweis
        if e.start < len(kopf) - 4:
            return False
    return True


_AKTIV = (b"<html", b"<!doctype", b"<script", b"<svg", b"<?xml-stylesheet", b"<iframe", b"<body")


def erkennen(kopf: bytes, dateiname: str, pfad: str | None = None) -> str:
    """Liefert den MIME-Typ oder wirft NichtErlaubt.

    kopf: die ersten Bytes der Datei. pfad: vollständige Datei für die
    Prüfung von ZIP-Containern (Office).
    """
    name = dateiname.lower()

    if kopf.startswith(b"%PDF-"):
        return "application/pdf"
    if kopf.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if kopf.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if kopf.startswith(b"GIF87a") or kopf.startswith(b"GIF89a"):
        return "image/gif"
    if kopf[:4] in (b"II*\x00", b"MM\x00*"):
        return "image/tiff"
    if kopf[:4] == b"RIFF" and kopf[8:12] == b"WEBP":
        return "image/webp"
    if kopf[4:8] == b"ftyp":
        marke = kopf[8:12]
        if marke in (b"heic", b"heix", b"mif1", b"msf1", b"heim", b"heis"):
            return "image/heic"
        if marke in (b"M4A ", b"M4B "):
            return "audio/mp4"
        return "video/mp4"
    if kopf.startswith(b"OggS"):
        return "audio/ogg"
    if kopf.startswith(b"ID3") or kopf[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"):
        return "audio/mpeg"
    if kopf.startswith(b"\x1a\x45\xdf\xa3"):
        return "video/webm"
    if kopf.startswith(b"PK\x03\x04"):
        return _zip_typ(pfad, name)
    if kopf.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        # Altes Office (doc/xls/msg)
        if name.endswith(".xls"):
            return "application/vnd.ms-excel"
        if name.endswith(".msg"):
            return "application/vnd.ms-outlook"
        return "application/msword"

    if _ist_text(kopf):
        klein = kopf.lower().lstrip()
        if any(m in klein for m in _AKTIV):
            raise NichtErlaubt("HTML, SVG und Skripte werden nicht angenommen")
        if name.endswith((".js", ".mjs", ".html", ".htm", ".svg", ".xhtml")):
            raise NichtErlaubt("HTML, SVG und Skripte werden nicht angenommen")
        if klein.startswith(b"<?xml") or klein.startswith(b"<"):
            # XRechnung, ELSTER, GAEB, evex: reines XML ohne Skript
            return "application/xml"
        if name.endswith(".csv"):
            return "text/csv"
        if name.endswith(".eml"):
            return "message/rfc822"
        if name.endswith((".json",)):
            return "application/json"
        return "text/plain"

    raise NichtErlaubt("Dateityp nicht erkannt oder nicht erlaubt")


_OFFICE = {
    "word/": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xl/": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "ppt/": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
}


def _zip_typ(pfad: str | None, name: str) -> str:
    if pfad is None:
        return "application/zip"
    try:
        with zipfile.ZipFile(pfad) as z:
            namen = z.namelist()
            if "mimetype" in namen:
                mt = z.read("mimetype")[:100].decode("ascii", "replace").strip()
                if mt.startswith("application/vnd.oasis.opendocument"):
                    return mt
            for praefix, mime in _OFFICE.items():
                if any(n.startswith(praefix) for n in namen):
                    return mime
    except zipfile.BadZipFile as e:
        raise NichtErlaubt("Beschädigtes ZIP") from e
    return "application/zip"


def sicherer_dateiname(name: str) -> str:
    """Dateiname für URL und Content-Disposition: ohne Pfad und Steuerzeichen."""
    name = name.replace("\\", "/").rsplit("/", 1)[-1].strip()
    name = "".join(c for c in name if c.isprintable() and c not in '"<>|*?:')
    name = name.lstrip(".") or "datei"
    return name[:180]


def ist_zip(daten: bytes) -> bool:
    return zipfile.is_zipfile(io.BytesIO(daten))
