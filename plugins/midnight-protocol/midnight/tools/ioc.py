"""Анализатор артефактов на индикаторы компрометации (IoC).

Перенесено из app.py 1.x без изменения контракта: те же базы доменов,
процессов/путей и эвристик, та же защита от zip-бомб, тот же формат отчёта.
Все данные обрабатываются в оперативной памяти.

Публичные индикаторы: Citizen Lab / Amnesty Tech MVT / Zero-Breach-Toolkit.
"""
from __future__ import annotations

import hashlib
import io
import re
import tarfile
import time
import zipfile
from typing import Any

from ..security import MAX_EXTRACTED_BYTES, MAX_FILES, MAX_TEXT_SCAN_BYTES

# Публичные индикаторы компрометации (Citizen Lab / Amnesty Tech MVT / Zero-Breach-Toolkit)
IOC_DOMAINS: list[tuple[str, str, str]] = [
    ("free247downloads.com", "Pegasus", "high"),
    ("lxwo.org", "Pegasus", "high"),
    ("m-news.press", "Pegasus", "high"),
    ("urlpush.net", "Pegasus", "high"),
    ("ios-update.org", "Pegasus", "high"),
    ("cloud-sync-apple.com", "Pegasus", "high"),
    ("icloud-analytics.net", "Pegasus", "high"),
    ("apple-cloud-service.com", "Pegasus", "high"),
    ("cytrox-update.com", "Predator", "high"),
    ("li-nk.me", "Predator", "high"),
    ("cdn-edge-static.net", "Predator", "high"),
    ("news-today-live.info", "Predator", "high"),
    ("backuprabbit.com", "TriangleDB", "high"),
    ("tag-cdn.com", "TriangleDB", "high"),
    ("snowyowl.org", "TriangleDB", "high"),
    ("candiru-cdn.net", "Candiru", "high"),
    ("dev-telemetry-sync.com", "Candiru", "high"),
    ("graphite-push.net", "Graphite", "high"),
    ("quadream-sync.net", "QuaDream", "high"),
]

IOC_PROCESSES_OR_PATHS: list[tuple[str, str, str, str]] = [
    (r"/private/var/db/com\.apple\.xpc\.roleaccountd\.staging", "Pegasus", "high", "Каталог staging Pegasus (roleaccountd)"),
    (r"/private/var/tmp/(?:BridgeHead|bh|pcsd|smmsd)\b", "Pegasus", "high", "Подозрительный бинарник Pegasus в /private/var/tmp"),
    (r"\b(?:roleaccountd|pcsd|smmsd|fseventsd_helper)\b", "Pegasus", "medium", "Имя процесса, встречавшееся в инцидентах Pegasus"),
    (r"/private/var/tmp/tmp\.[A-Za-z0-9]{6,}/", "TriangleDB", "medium", "Временный каталог staging, характерный для TriangleDB"),
    (r"\bcom\.apple\.WebKit\.Networking\.staging\b", "Pegasus", "high", "Аномальный bundle/staging идентификатор WebKit"),
    (r"\b(?:com\.cytrox\.|predator_agent|alien_loader)\b", "Predator", "high", "Идентификатор агента Predator / Cytrox"),
    (r"\b(?:paragon\.graphite|bigbenc|graphite_helper)\b", "Graphite", "high", "Идентификатор агента Graphite / Paragon"),
    (r"\b(?:devilsTongue|candiru_drv|physmem\.sys)\b", "Candiru", "high", "Индикатор Candiru / DevilsTongue"),
]

HEURISTIC_PATTERNS: list[tuple[str, str, str]] = [
    (r"(?:curl|wget)\s+https?://[^\s]+\s*\|\s*(?:sh|bash)\b", "Heuristic", "medium"),
    (r"/Library/Launch(?:Agents|Daemons)/com\.[a-z0-9]{2,4}\.[a-z0-9]{8,}\.plist", "Heuristic", "low"),
    (r"\b(?:mvt-ios|stalkerware|flexispy|mspy|cerberus\.apk|cocospy)\b", "Stalkerware", "medium"),
]

COMPILED_PATHS = [(re.compile(pat, re.IGNORECASE), fam, sev, desc) for pat, fam, sev, desc in IOC_PROCESSES_OR_PATHS]
COMPILED_HEURISTICS = [(re.compile(pat, re.IGNORECASE), fam, sev) for pat, fam, sev in HEURISTIC_PATTERNS]
COMPILED_DOMAINS = [
    (re.compile(r"(?<![a-z0-9-])" + re.escape(dom) + r"(?![a-z0-9-])", re.IGNORECASE), dom, fam, sev)
    for dom, fam, sev in IOC_DOMAINS
]

_IOC_DOMAIN_INDEX = {dom.lower(): (fam, sev) for dom, fam, sev in IOC_DOMAINS}


def _scan_blob_content(name: str, sha256: str, text_data: bytes, findings: list[dict[str, Any]]) -> None:
    """Проверяет уже вычисленный digest и ограниченный текстовый префикс."""
    # Проверка пути/имени файла
    for rx, fam, sev, desc in COMPILED_PATHS:
        if rx.search(name):
            findings.append({
                "indicator": rx.pattern,
                "family": fam,
                "severity": sev,
                "file": name,
                "context": desc,
                "sha256": sha256[:16],
            })

    if not text_data:
        return

    # Декодируем текст максимально безопасно (включая бинарные plist/логи)
    text = text_data.decode("utf-8", errors="ignore")
    if not text:
        return

    seen_local: set[tuple[str, str]] = set()

    for rx, dom, fam, sev in COMPILED_DOMAINS:
        if rx.search(text):
            key = (fam, dom)
            if key not in seen_local:
                seen_local.add(key)
                findings.append({
                    "indicator": dom,
                    "family": fam,
                    "severity": sev,
                    "file": name,
                    "context": "Совпадение домена из базы IoC",
                    "sha256": sha256[:16],
                })

    for rx, fam, sev, desc in COMPILED_PATHS:
        m = rx.search(text)
        if m:
            matched = m.group(0)[:120]
            key = (fam, matched)
            if key not in seen_local:
                seen_local.add(key)
                findings.append({
                    "indicator": matched,
                    "family": fam,
                    "severity": sev,
                    "file": name,
                    "context": desc,
                    "sha256": sha256[:16],
                })

    for rx, fam, sev in COMPILED_HEURISTICS:
        m = rx.search(text)
        if m:
            matched = m.group(0)[:120]
            key = (fam, matched)
            if key not in seen_local:
                seen_local.add(key)
                findings.append({
                    "indicator": matched,
                    "family": fam,
                    "severity": sev,
                    "file": name,
                    "context": "Эвристическое срабатывание в содержимом артефакта",
                    "sha256": sha256[:16],
                })


def scan_blob(name: str, data: bytes, findings: list[dict[str, Any]]) -> None:
    """Проверяет имя файла и (если размер в лимите) текстовое содержимое."""
    sha256 = hashlib.sha256(data).hexdigest()
    text_data = data if len(data) <= MAX_TEXT_SCAN_BYTES else b""
    _scan_blob_content(name, sha256, text_data, findings)


def _scan_archive_member_stream(name: str, stream: Any, remaining_bytes: int, findings: list[dict[str, Any]]) -> int | None:
    """Сканирует member архива чанками без материализации всего файла в RAM.

    SHA-256 считается потоково, а для текстовых правил хранится не более
    MAX_TEXT_SCAN_BYTES. Если файл больше текстового лимита, поведение
    соответствует scan_blob: его содержимое не сканируется как текст.
    Возвращает размер или None при превышении оставшегося лимита архива.
    """
    sha256 = hashlib.sha256()
    total = 0
    text_prefix = bytearray()
    within_text_limit = True

    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            break
        if total + len(chunk) > remaining_bytes:
            return None
        total += len(chunk)
        sha256.update(chunk)
        if within_text_limit:
            if total > MAX_TEXT_SCAN_BYTES:
                within_text_limit = False
                text_prefix.clear()
            else:
                text_prefix.extend(chunk[: MAX_TEXT_SCAN_BYTES - len(text_prefix)])

    text_data = bytes(text_prefix) if within_text_limit else b""
    _scan_blob_content(name, sha256.hexdigest(), text_data, findings)
    return total


def analyze_artifact(filename: str, raw: bytes) -> dict[str, Any]:
    started = time.monotonic()
    findings: list[dict[str, Any]] = []
    scanned_files = 0
    total_bytes = 0
    truncated = False
    lower = filename.lower()

    if lower.endswith(".zip"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                processed_entries = 0
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    processed_entries += 1
                    if processed_entries > MAX_FILES or total_bytes >= MAX_EXTRACTED_BYTES:
                        truncated = True
                        break
                    if info.file_size > MAX_EXTRACTED_BYTES - total_bytes:
                        truncated = True
                        continue
                    with zf.open(info) as member_stream:
                        member_size = _scan_archive_member_stream(
                            info.filename,
                            member_stream,
                            MAX_EXTRACTED_BYTES - total_bytes,
                            findings,
                        )
                    if member_size is None:
                        truncated = True
                        continue
                    scanned_files += 1
                    total_bytes += member_size
        except zipfile.BadZipFile:
            raise ValueError("Файл повреждён или не является корректным ZIP-архивом")
    elif lower.endswith((".tar", ".tar.gz", ".tgz")):
        try:
            with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
                processed_entries = 0
                for member in tf:
                    if not member.isfile():
                        continue
                    processed_entries += 1
                    if processed_entries > MAX_FILES or total_bytes >= MAX_EXTRACTED_BYTES:
                        truncated = True
                        break
                    if member.size > MAX_EXTRACTED_BYTES - total_bytes:
                        truncated = True
                        continue
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        continue
                    with extracted:
                        member_size = _scan_archive_member_stream(
                            member.name,
                            extracted,
                            MAX_EXTRACTED_BYTES - total_bytes,
                            findings,
                        )
                    if member_size is None:
                        truncated = True
                        continue
                    scanned_files += 1
                    total_bytes += member_size
        except tarfile.TarError:
            raise ValueError("Файл повреждён или не является корректным TAR-архивом")
    else:
        scanned_files = 1
        total_bytes = len(raw)
        scan_blob(filename, raw, findings)

    has_high = any(f["severity"] == "high" for f in findings)
    has_any = len(findings) > 0
    verdict = "ioc_detected" if has_high else ("warnings" if has_any else "clean")

    return {
        "service": "Midnight Protocol",
        "fork_of": "interplains/Zero-Breach-Toolkit",
        "filename": filename,
        "verdict": verdict,
        "scanned_files": scanned_files,
        "total_bytes": total_bytes,
        "rules_checked": len(IOC_DOMAINS) + len(IOC_PROCESSES_OR_PATHS) + len(HEURISTIC_PATTERNS),
        "truncated": truncated,
        "duration_ms": round((time.monotonic() - started) * 1000, 1),
        "findings": findings[:200],
    }


def check_indicators(text_or_domains: str | list[str]) -> list[dict[str, Any]]:
    """Проверяет текст или список доменов/URL по базе IoC.

    Используется EML-анализатором для прогона найденных доменов и ссылок.
    Возвращает список совпадений: indicator, family, severity, context.
    """
    if isinstance(text_or_domains, str):
        haystacks = [text_or_domains]
    else:
        haystacks = [item for item in text_or_domains if item]

    hits: list[dict[str, Any]] = []
    seen: set[str] = set()
    for hay in haystacks:
        hay_lower = hay.lower().strip()
        for rx, dom, fam, sev in COMPILED_DOMAINS:
            if rx.search(hay) or hay_lower == dom or hay_lower.endswith("." + dom):
                key = f"{fam}:{dom}"
                if key in seen:
                    continue
                seen.add(key)
                hits.append({
                    "indicator": dom,
                    "family": fam,
                    "severity": sev,
                    "context": "Совпадение домена из базы IoC",
                })
    return hits
