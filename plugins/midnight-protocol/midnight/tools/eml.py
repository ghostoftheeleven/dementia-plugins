"""Анализ писем .eml (RFC 5322) и Outlook .msg: конверт, аутентификация,
цепочка доставки, вложения, ссылки, QR-коды (quishing) и оценка фишинга.

Все данные обрабатываются в памяти, без записи на диск.
"""
from __future__ import annotations

import hashlib
import io
import re
import time
from datetime import date, datetime
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from typing import Any

from .ioc import check_indicators

MAX_EMAIL_BYTES = 50 * 1024 * 1024
MAX_QR_IMAGE_BYTES = 15 * 1024 * 1024
MAX_QR_PIXELS = 12_000_000
MAX_PDF_IMAGE_BYTES = 10 * 1024 * 1024
MAX_PDF_TOTAL_IMAGE_BYTES = 25 * 1024 * 1024

try:
    import extract_msg  # type: ignore
except ImportError:  # pragma: no cover
    extract_msg = None

try:
    # pyzbar при импорте подгружает libzbar — на системах без неё
    # (Windows вне контейнера) падает с ImportError/OSError: деградируем мягко.
    from pyzbar.pyzbar import decode as zbar_decode  # type: ignore
except Exception:
    zbar_decode = None

try:
    from PIL import Image
    Image.MAX_IMAGE_PIXELS = MAX_QR_PIXELS
except ImportError:  # pragma: no cover
    Image = None

try:
    import pypdf
except ImportError:  # pragma: no cover
    pypdf = None

_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Сигнатуры файлов по magic bytes: (сигнатура, смещение, mime, семейство)
MAGIC_SIGNATURES: list[tuple[bytes, int, str, str]] = [
    (b"MZ", 0, "application/x-msdownload", "executable"),
    (b"PK\x03\x04", 0, "application/zip", "archive"),
    (b"PK\x05\x06", 0, "application/zip", "archive"),
    (b"%PDF", 0, "application/pdf", "document"),
    (b"\x89PNG\r\n\x1a\n", 0, "image/png", "image"),
    (b"\xff\xd8\xff", 0, "image/jpeg", "image"),
    (b"GIF87a", 0, "image/gif", "image"),
    (b"GIF89a", 0, "image/gif", "image"),
    (b"Rar!\x1a\x07", 0, "application/x-rar-compressed", "archive"),
    (b"\x1f\x8b", 0, "application/gzip", "archive"),
    (b"7z\xbc\xaf\x27\x1c", 0, "application/x-7z-compressed", "archive"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "application/x-ole-storage", "ole-document"),
    (b"RIFF", 0, "audio/wav", "media"),
    (b"\x00\x00\x01\x00", 0, "image/x-icon", "image"),
    (b"{\rtf", 0, "application/rtf", "document"),
]

EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".msi", ".hta", ".cpl"}
DOCUMENT_EXTENSIONS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".txt", ".csv"}
IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ico", ".tif", ".tiff"}
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".gz", ".tar", ".iso"}


def detect_magic(data: bytes) -> tuple[str, str]:
    """Возвращает (mime, семейство) по magic bytes или ('application/octet-stream', 'unknown')."""
    for sig, offset, mime, family in MAGIC_SIGNATURES:
        if len(data) >= offset + len(sig) and data[offset:offset + len(sig)] == sig:
            if family == "archive" and sig == b"PK\x03\x04" and data[:4] == b"PK\x03\x04":
                # OOXML-документы тоже zip — уточняем по типичным маркерам
                if b"word/document.xml" in data[:65536]:
                    return "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "document"
                if b"xl/workbook.xml" in data[:65536]:
                    return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "document"
                if b"ppt/presentation.xml" in data[:65536]:
                    return "application/vnd.openxmlformats-officedocument.presentationml.presentation", "document"
            return mime, family
    stripped = data[:512].lstrip()
    if stripped.startswith((b"<html", b"<!DOCTYPE html", b"<HTML")):
        return "text/html", "html"
    return "application/octet-stream", "unknown"


def _extract_addr_domain(value: str | None) -> str | None:
    if not value:
        return None
    addrs = getaddresses([value])
    for _name, addr in addrs:
        if "@" in addr:
            return addr.rsplit("@", 1)[1].lower().strip()
    return None


def _parse_authentication_results(values: list[str]) -> dict[str, Any]:
    """Разбор Authentication-Results: spf/dkim/dmarc вердикты."""
    result: dict[str, Any] = {"raw": values[:5], "spf": None, "dkim": None, "dmarc": None, "details": []}
    joined = "; ".join(values)
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}=(\w+)", joined, re.IGNORECASE)
        if m:
            result[mech] = m.group(1).lower()
    return result


def _parse_received_spf(values: list[str]) -> dict[str, Any] | None:
    if not values:
        return None
    first = values[0]
    m = re.match(r"\s*(\w+)", first)
    return {
        "result": m.group(1).lower() if m else None,
        "raw": first[:500],
    }


def _parse_dkim_signatures(values: list[str]) -> list[dict[str, Any]]:
    out = []
    for raw in values:
        entry: dict[str, Any] = {"raw": raw[:500]}
        md = re.search(r"(?:^|;)\s*d=([^;\s]+)", raw, re.IGNORECASE)
        ms = re.search(r"(?:^|;)\s*s=([^;\s]+)", raw, re.IGNORECASE)
        if md:
            entry["domain"] = md.group(1).strip()
        if ms:
            entry["selector"] = ms.group(1).strip()
        out.append(entry)
    return out


def _parse_received_chain(values: list[str]) -> list[dict[str, Any]]:
    """Разбор цепочки Received (в порядке от последнего к первому hop)."""
    hops: list[dict[str, Any]] = []
    prev_time = None
    # Received-заголовки идут от верхнего (последний сервер) к нижнему (отправитель)
    for idx, raw in enumerate(values):
        hop: dict[str, Any] = {"index": idx, "raw": raw[:800]}
        mfrom = re.search(r"\bfrom\s+([^\s;(]+)", raw, re.IGNORECASE)
        mby = re.search(r"\bby\s+([^\s;(]+)", raw, re.IGNORECASE)
        if mfrom:
            hop["from"] = mfrom.group(1)
        if mby:
            hop["by"] = mby.group(1)
        ips = [ip for ip in _IP_RE.findall(raw) if not ip.startswith(("127.", "10.", "0."))]
        if ips:
            hop["ips"] = sorted(set(ips))
        # Дата/время в конце заголовка после ';'
        if ";" in raw:
            date_part = raw.rsplit(";", 1)[1].strip()
            try:
                dt = parsedate_to_datetime(date_part)
                hop["timestamp"] = dt.isoformat()
                if prev_time is not None:
                    hop["delay_seconds"] = round((prev_time - dt).total_seconds(), 1)
                prev_time = dt
            except Exception:
                pass
        hops.append(hop)
    return hops


def _decode_qr_from_image(data: bytes) -> list[dict[str, str]]:
    """Пытается декодировать QR/штрих-коды изображения. Мягкая деградация."""
    if zbar_decode is None or Image is None or len(data) > MAX_QR_IMAGE_BYTES:
        return []
    try:
        img = Image.open(io.BytesIO(data))
        if img.width * img.height > MAX_QR_PIXELS:
            return []
        results = []
        for code in zbar_decode(img):
            results.append({
                "type": str(code.type),
                "data": code.data.decode("utf-8", errors="replace")[:2000],
            })
        return results
    except Exception:
        return []


def _pdf_page_images(data: bytes, max_pages: int = 3) -> list[bytes]:
    """Извлекает изображения первых страниц PDF с лимитами от decompression bomb."""
    if pypdf is None:
        return []
    images: list[bytes] = []
    total_bytes = 0
    try:
        reader = pypdf.PdfReader(io.BytesIO(data))
        for page in reader.pages[:max_pages]:
            try:
                for img in page.images:
                    image_data = img.data
                    if len(image_data) > MAX_PDF_IMAGE_BYTES:
                        continue
                    if total_bytes + len(image_data) > MAX_PDF_TOTAL_IMAGE_BYTES:
                        return images
                    images.append(image_data)
                    total_bytes += len(image_data)
                    if len(images) >= 20:
                        return images
            except Exception:
                continue
    except Exception:
        return []
    return images


def _analyze_attachment(filename: str, declared_mime: str, data: bytes) -> dict[str, Any]:
    real_mime, family = detect_magic(data)
    lower = (filename or "").lower()
    ext = "." + lower.rsplit(".", 1)[1] if "." in lower else ""

    spoofed = False
    spoof_reason = None
    # Подмена: исполняемый/архивный контент под видом документа или изображения
    if family in {"executable"} and ext in DOCUMENT_EXTENSIONS | IMAGE_EXTENSIONS | ARCHIVE_EXTENSIONS | {".msg", ".eml"}:
        spoofed = True
        spoof_reason = f"Исполняемый файл (MZ) замаскирован под «{ext}»"
    elif family == "archive" and ext in DOCUMENT_EXTENSIONS - {".zip"} | IMAGE_EXTENSIONS:
        if ext not in ARCHIVE_EXTENSIONS and real_mime == "application/zip" and ext not in {".docx", ".xlsx", ".pptx"}:
            spoofed = True
            spoof_reason = f"ZIP-архив замаскирован под «{ext}»"
    elif family == "html" and ext in DOCUMENT_EXTENSIONS | IMAGE_EXTENSIONS:
        spoofed = True
        spoof_reason = f"HTML-страница замаскирована под «{ext}»"
    elif family == "executable" and ext in EXECUTABLE_EXTENSIONS:
        spoofed = False

    entry: dict[str, Any] = {
        "filename": filename or "(без имени)",
        "declared_mime": declared_mime or "application/octet-stream",
        "real_mime": real_mime,
        "real_family": family,
        "extension": ext,
        "size": len(data),
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "extension_spoofed": spoofed,
        "executable": family == "executable" or ext in EXECUTABLE_EXTENSIONS,
    }
    if spoof_reason:
        entry["spoof_reason"] = spoof_reason
    return entry


def _score_signal(signals: list[dict[str, Any]], weight: int, key: str, text: str) -> None:
    signals.append({"key": key, "weight": weight, "explanation": text})


def analyze_eml(raw: bytes, filename: str = "message.eml") -> dict[str, Any]:
    """Полный анализ письма .eml или .msg из байтов (в памяти)."""
    started = time.monotonic()
    if len(raw) > MAX_EMAIL_BYTES:
        raise ValueError("Письмо превышает лимит 50 МБ")

    if filename.lower().endswith(".msg") or raw[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return _analyze_msg(raw, filename, started)
    return _analyze_rfc5322(raw, filename, started)


def _finalize(result: dict[str, Any], started: float) -> dict[str, Any]:
    weights = sum(s["weight"] for s in result["signals"])
    result["phishing_score"] = min(100, weights)
    result["duration_ms"] = round((time.monotonic() - started) * 1000, 1)
    return result


def _analyze_rfc5322(raw: bytes, filename: str, started: float) -> dict[str, Any]:
    msg = BytesParser(policy=policy.default).parsebytes(raw)

    headers_block = {k: str(v) for k, v in msg.items()}
    envelope = {
        "from": str(msg.get("From", "")) or None,
        "to": str(msg.get("To", "")) or None,
        "cc": str(msg.get("Cc", "")) or None,
        "reply_to": str(msg.get("Reply-To", "")) or None,
        "return_path": str(msg.get("Return-Path", "")) or None,
        "subject": str(msg.get("Subject", "")) or None,
        "date": str(msg.get("Date", "")) or None,
        "message_id": str(msg.get("Message-ID", "")) or None,
    }

    signals: list[dict[str, Any]] = []

    # --- Несоответствия конверта ------------------------------------------
    from_domain = _extract_addr_domain(envelope["from"])
    reply_domain = _extract_addr_domain(envelope["reply_to"])
    return_domain = _extract_addr_domain(envelope["return_path"])

    mismatches: list[str] = []
    if reply_domain and from_domain and reply_domain != from_domain:
        mismatches.append("from_reply_to")
        _score_signal(signals, 25, "from_reply_to_mismatch",
                      f"Домен Reply-To ({reply_domain}) отличается от домена отправителя From ({from_domain}) — ответы уйдут на другой адрес.")
    if return_domain and from_domain and return_domain != from_domain:
        mismatches.append("from_return_path")
        _score_signal(signals, 20, "from_return_path_mismatch",
                      f"Return-Path ({return_domain}) не совпадает с доменом From ({from_domain}) — типичный признак подделки отправителя.")

    # --- Аутентификация ----------------------------------------------------
    auth_results = _parse_authentication_results(msg.get_all("Authentication-Results") or [])
    received_spf = _parse_received_spf(msg.get_all("Received-SPF") or [])
    dkim_signatures = _parse_dkim_signatures(msg.get_all("DKIM-Signature") or [])

    spf_verdict = auth_results.get("spf") or (received_spf or {}).get("result")
    dkim_verdict = auth_results.get("dkim")
    dmarc_verdict = auth_results.get("dmarc")

    if spf_verdict in {"fail", "softfail"}:
        _score_signal(signals, 30, "spf_fail",
                      f"SPF-проверка завершилась с результатом «{spf_verdict}» — сервер отправителя не авторизован доменом.")
    if dkim_verdict in {"fail"}:
        _score_signal(signals, 30, "dkim_fail", "DKIM-подпись не прошла проверку — письмо могло быть изменено или подделано.")
    if dmarc_verdict in {"fail"}:
        _score_signal(signals, 35, "dmarc_fail", "DMARC-проверка не пройдена — домен отправителя подделан.")
    if not any([spf_verdict, dkim_verdict, dmarc_verdict]):
        _score_signal(signals, 10, "no_auth_results",
                      "В письме нет результатов аутентификации (Authentication-Results) — невозможно подтвердить отправителя.")

    authentication = {
        "authentication_results": auth_results,
        "received_spf": received_spf,
        "dkim_signatures": dkim_signatures,
        "spf": spf_verdict,
        "dkim": dkim_verdict,
        "dmarc": dmarc_verdict,
    }

    # --- Цепочка доставки --------------------------------------------------
    received_chain = _parse_received_chain(msg.get_all("Received") or [])

    # --- Тело письма -------------------------------------------------------
    text_body = ""
    html_body = ""
    attachments: list[dict[str, Any]] = []
    qr_findings: list[dict[str, Any]] = []
    qr_supported = zbar_decode is not None and Image is not None

    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = (part.get_content_disposition() or "").lower()
            if ctype == "multipart/alternative" or ctype.startswith("multipart/"):
                continue
            if disp == "attachment" or part.get_filename():
                payload = part.get_payload(decode=True) or b""
                att = _analyze_attachment(part.get_filename() or "", ctype, payload)
                attachments.append(att)
            elif ctype == "text/plain" and not text_body:
                text_body = _safe_payload_text(part)
            elif ctype == "text/html" and not html_body:
                html_body = _safe_payload_text(part)
            elif ctype.startswith("image/") and disp in {"inline", ""} and part.get_filename():
                payload = part.get_payload(decode=True) or b""
                att = _analyze_attachment(part.get_filename() or "", ctype, payload)
                att["inline"] = True
                attachments.append(att)
    else:
        ctype = msg.get_content_type()
        if ctype == "text/html":
            html_body = _safe_payload_text(msg)
        else:
            text_body = _safe_payload_text(msg)

    # --- QR-коды (quishing) ------------------------------------------------
    # повторный проход с повторным извлечением payload (attachments не хранят байты)
    if qr_supported:
        idx = 0
        for part in (msg.walk() if msg.is_multipart() else []):
            if (part.get_content_disposition() or "").lower() == "attachment" or part.get_filename():
                payload = part.get_payload(decode=True) or b""
                if idx >= len(attachments):
                    break
                att = attachments[idx]
                idx += 1
                codes = _decode_qr_from_image(payload) if att["real_family"] == "image" else []
                if att["real_mime"] == "application/pdf":
                    for img_bytes in _pdf_page_images(payload):
                        codes.extend(_decode_qr_from_image(img_bytes))
                for code in codes:
                    qr_findings.append({"attachment": att["filename"], **code})
                    _score_signal(signals, 30, "quishing_qr",
                                  f"Во вложении «{att['filename']}» обнаружен QR-код — типичный приём quishing (обход ссылочных фильтров). Данные: {code['data'][:120]}")

    if not qr_supported:
        qr_note = "Декодер QR-кодов (pyzbar/libzbar) недоступен — проверка quishing пропущена"
    else:
        qr_note = None

    # --- URL и домены ------------------------------------------------------
    url_source = "\n".join([text_body or "", html_body or ""])
    urls = sorted(set(u.rstrip(".,;)>\"'") for u in _URL_RE.findall(url_source)))
    domains = sorted(set(_DOMAIN_RE.findall(url_source)))
    # домены из From не считаем индикатором сами по себе
    ioc_hits = check_indicators(urls + domains)
    if ioc_hits:
        fams = ", ".join(sorted({h["family"] for h in ioc_hits}))
        _score_signal(signals, 60, "ioc_match",
                      f"Ссылки/домены письма совпадают с базой IoC ({fams}) — высокая вероятность вредоносной кампании.")

    # Подозрительные URL: IP вместо домена, punycode
    suspicious_urls = []
    for u in urls:
        host = re.sub(r"^https?://", "", u).split("/")[0].split(":")[0]
        if _IP_RE.fullmatch(host):
            suspicious_urls.append({"url": u, "reason": "IP-адрес вместо домена"})
        elif "xn--" in host:
            suspicious_urls.append({"url": u, "reason": "Punycode-домен (возможна гомографическая подмена)"})
    if suspicious_urls:
        _score_signal(signals, 20, "suspicious_urls",
                      "Обнаружены подозрительные ссылки: " + "; ".join(sorted({s["reason"] for s in suspicious_urls})))

    # --- Вложения-риски ----------------------------------------------------
    for att in attachments:
        if att["extension_spoofed"]:
            _score_signal(signals, 40, "extension_spoofing",
                          f"Вложение «{att['filename']}»: {att.get('spoof_reason', 'несоответствие расширения содержимому')}.")
        elif att["executable"]:
            _score_signal(signals, 25, "executable_attachment",
                          f"Вложение «{att['filename']}» является исполняемым файлом/скриптом — высокий риск.")

    # Ключевые слова срочности в теме
    subject_lower = (envelope["subject"] or "").lower()
    urgency_words = ["срочно", "urgent", "немедленно", "парол", "password", "verify", "suspended", "заблокир", "оплат", "invoice", "счёт", "счет"]
    if any(w in subject_lower for w in urgency_words):
        _score_signal(signals, 10, "urgency_subject",
                      "Тема письма содержит слова давления/срочности — социальная инженерия.")

    result: dict[str, Any] = {
        "format": "eml",
        "filename": filename,
        "size": len(raw),
        "envelope": envelope,
        "mismatches": mismatches,
        "authentication": authentication,
        "received_chain": received_chain,
        "text_body": text_body,
        "html_body": html_body,
        "attachments": attachments,
        "urls": urls,
        "domains": domains,
        "suspicious_urls": suspicious_urls,
        "ioc_hits": ioc_hits,
        "qr_codes": qr_findings,
        "qr_scan_note": qr_note,
        "headers": headers_block,
        "signals": signals,
    }
    return _finalize(result, started)


def _safe_payload_text(part: Any) -> str:
    try:
        payload = part.get_payload(decode=True) or b""
        charset = part.get_content_charset() or "utf-8"
        return payload.decode(charset, errors="replace")[:512 * 1024]
    except Exception:
        try:
            return str(part.get_payload())[:512 * 1024]
        except Exception:
            return ""


def _to_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", errors="replace") or None
    text = str(value)
    return text or None


def _to_bytes(value: Any) -> bytes:
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8", errors="replace")
    return b""


def _analyze_msg(raw: bytes, filename: str, started: float) -> dict[str, Any]:
    """Анализ Outlook .msg через extract_msg из BytesIO."""
    if extract_msg is None:
        raise ValueError("Библиотека extract-msg недоступна — анализ .msg невозможен")

    signals: list[dict[str, Any]] = []
    try:
        with extract_msg.openMsg(io.BytesIO(raw)) as msg:
            header_obj = msg.header
            envelope = {
                "from": _to_text(msg.sender),
                "to": _to_text(msg.to),
                "cc": _to_text(msg.cc),
                "reply_to": _to_text(header_obj.get("Reply-To") if header_obj else None),
                "return_path": _to_text(header_obj.get("Return-Path") if header_obj else None),
                "subject": _to_text(msg.subject),
                "date": _to_text(msg.date),
                "message_id": _to_text(msg.messageId),
            }
            text_body = (_to_text(msg.body) or "")[:512 * 1024]
            html_body = ""
            try:
                html = msg.htmlBody
                if html:
                    html_body = (_to_text(html) or "")[:512 * 1024]
            except Exception:
                html_body = ""

            attachments: list[dict[str, Any]] = []
            qr_findings: list[dict[str, Any]] = []
            qr_supported = zbar_decode is not None and Image is not None
            for att in msg.attachments:
                data = _to_bytes(getattr(att, "data", None))
                name = (
                    _to_text(getattr(att, "longFilename", None))
                    or _to_text(getattr(att, "shortFilename", None))
                    or "(без имени)"
                )
                declared_mime = _to_text(getattr(att, "mimetype", None)) or "application/octet-stream"
                entry = _analyze_attachment(name, declared_mime, data)
                attachments.append(entry)
                if qr_supported and data:
                    codes = _decode_qr_from_image(data) if entry["real_family"] == "image" else []
                    if entry["real_mime"] == "application/pdf":
                        for img in _pdf_page_images(data):
                            codes.extend(_decode_qr_from_image(img))
                    for code in codes:
                        qr_findings.append({"attachment": name, **code})
                        _score_signal(signals, 30, "quishing_qr",
                                      f"Во вложении «{name}» обнаружен QR-код — типичный приём quishing. Данные: {code['data'][:120]}")

            headers_block = {str(k): str(v) for k, v in header_obj.items()} if header_obj else {}
            auth_hdrs = [str(v) for v in (header_obj.get_all("Authentication-Results") or [])] if header_obj else []
            spf_hdrs = [str(v) for v in (header_obj.get_all("Received-SPF") or [])] if header_obj else []
            dkim_hdrs = [str(v) for v in (header_obj.get_all("DKIM-Signature") or [])] if header_obj else []
            recv_hdrs = [str(v) for v in (header_obj.get_all("Received") or [])] if header_obj else []
            auth_results = _parse_authentication_results(auth_hdrs) if header_obj else {"raw": [], "spf": None, "dkim": None, "dmarc": None, "details": []}
            received_spf = _parse_received_spf(spf_hdrs) if header_obj else None
            dkim_signatures = _parse_dkim_signatures(dkim_hdrs) if header_obj else []
            received_chain = _parse_received_chain(recv_hdrs) if header_obj else []
    except ValueError:
        raise
    except Exception as err:
        raise ValueError(f"Не удалось разобрать файл .msg: {err}") from err

    from_domain = _extract_addr_domain(envelope["from"])
    reply_domain = _extract_addr_domain(envelope["reply_to"])
    return_domain = _extract_addr_domain(envelope["return_path"])
    mismatches: list[str] = []
    if reply_domain and from_domain and reply_domain != from_domain:
        mismatches.append("from_reply_to")
        _score_signal(signals, 25, "from_reply_to_mismatch",
                      f"Домен Reply-To ({reply_domain}) отличается от домена отправителя From ({from_domain}).")
    if return_domain and from_domain and return_domain != from_domain:
        mismatches.append("from_return_path")
        _score_signal(signals, 20, "from_return_path_mismatch",
                      f"Return-Path ({return_domain}) не совпадает с доменом From ({from_domain}).")

    spf_verdict = auth_results.get("spf") or (received_spf or {}).get("result")
    dkim_verdict = auth_results.get("dkim")
    dmarc_verdict = auth_results.get("dmarc")
    if spf_verdict in {"fail", "softfail"}:
        _score_signal(signals, 30, "spf_fail",
                      f"SPF-проверка завершилась с результатом «{spf_verdict}» — сервер отправителя не авторизован доменом.")
    if dkim_verdict in {"fail"}:
        _score_signal(signals, 30, "dkim_fail", "DKIM-подпись не прошла проверку — письмо могло быть изменено или подделано.")
    if dmarc_verdict in {"fail"}:
        _score_signal(signals, 35, "dmarc_fail", "DMARC-проверка не пройдена — домен отправителя подделан.")
    if not any([spf_verdict, dkim_verdict, dmarc_verdict]):
        _score_signal(signals, 10, "no_auth_results",
                      "В письме нет результатов аутентификации (Authentication-Results) — невозможно подтвердить отправителя.")

    url_source = "\n".join([text_body or "", html_body or ""])
    urls = sorted(set(u.rstrip(".,;)>\"'") for u in _URL_RE.findall(url_source)))
    domains = sorted(set(_DOMAIN_RE.findall(url_source)))
    ioc_hits = check_indicators(urls + domains)
    if ioc_hits:
        fams = ", ".join(sorted({h["family"] for h in ioc_hits}))
        _score_signal(signals, 60, "ioc_match",
                      f"Ссылки/домены письма совпадают с базой IoC ({fams}).")

    suspicious_urls = []
    for u in urls:
        host = re.sub(r"^https?://", "", u).split("/")[0].split(":")[0]
        if _IP_RE.fullmatch(host):
            suspicious_urls.append({"url": u, "reason": "IP-адрес вместо домена"})
        elif "xn--" in host:
            suspicious_urls.append({"url": u, "reason": "Punycode-домен (возможна гомографическая подмена)"})
    if suspicious_urls:
        _score_signal(signals, 20, "suspicious_urls",
                      "Обнаружены подозрительные ссылки: " + "; ".join(sorted({s["reason"] for s in suspicious_urls})))

    for att in attachments:
        if att["extension_spoofed"]:
            _score_signal(signals, 40, "extension_spoofing",
                          f"Вложение «{att['filename']}»: {att.get('spoof_reason', 'несоответствие расширения содержимому')}.")
        elif att["executable"]:
            _score_signal(signals, 25, "executable_attachment",
                          f"Вложение «{att['filename']}» является исполняемым файлом/скриптом.")

    subject_lower = (envelope["subject"] or "").lower()
    urgency_words = ["срочно", "urgent", "немедленно", "парол", "password", "verify", "suspended", "заблокир", "оплат", "invoice", "счёт", "счет"]
    if any(w in subject_lower for w in urgency_words):
        _score_signal(signals, 10, "urgency_subject",
                      "Тема письма содержит слова давления/срочности — социальная инженерия.")

    result: dict[str, Any] = {
        "format": "msg",
        "filename": filename,
        "size": len(raw),
        "envelope": envelope,
        "mismatches": mismatches,
        "authentication": {
            "authentication_results": auth_results,
            "received_spf": received_spf,
            "dkim_signatures": dkim_signatures,
            "spf": spf_verdict,
            "dkim": dkim_verdict,
            "dmarc": dmarc_verdict,
        },
        "received_chain": received_chain,
        "text_body": text_body,
        "html_body": html_body,
        "attachments": attachments,
        "urls": urls,
        "domains": domains,
        "suspicious_urls": suspicious_urls,
        "ioc_hits": ioc_hits,
        "qr_codes": qr_findings,
        "qr_scan_note": None if qr_supported else "Декодер QR-кодов (pyzbar/libzbar) недоступен — проверка quishing пропущена",
        "headers": headers_block,
        "signals": signals,
    }
    return _finalize(result, started)
