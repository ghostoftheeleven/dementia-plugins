"""FastAPI-приложение Midnight Protocol 2.0.

Запуск: uvicorn midnight.server:app (WORKDIR /srv/midnight — см. Dockerfile).
Важно: старые версии панели могут монтировать /app/app.py поверх контейнера,
поэтому весь код живёт в /srv/midnight и не зависит от /app.
"""
from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .security import MAX_UPLOAD_BYTES, SsrfError, headers_cache, emailsec_cache, osint_cache  # noqa: F401  (кэши инициализируются при импорте)
from .tools import ioc, eml, email_security, headers as headers_tool, osint, ports as ports_tool


def _load_access_token() -> str:
    """Читает токен из secret-файла, а при его отсутствии — из переменной окружения."""
    file_path = os.environ.get("ACCESS_TOKEN_FILE", "").strip()
    if file_path:
        try:
            value = Path(file_path).read_text(encoding="utf-8").strip()
            if value:
                return value
        except OSError:
            pass
    return os.environ.get("ACCESS_TOKEN", "").strip()


ACCESS_TOKEN = _load_access_token()
# Токен задан (файлом или переменной), даже если прочитать его не удалось: пустое значение тогда
# не означает «авторизация не нужна» — доступ закрывается до восстановления токена (fail-closed)
ACCESS_TOKEN_REQUIRED = bool(
    os.environ.get("ACCESS_TOKEN_FILE", "").strip() or os.environ.get("ACCESS_TOKEN", "").strip()
)
STATIC_DIR = Path(__file__).resolve().parent / "static"
DATA_DIR = Path(__file__).resolve().parent / "data"
UPLOAD_CHUNK_BYTES = 64 * 1024
AUTH_JSON_LIMIT_BYTES = 16 * 1024
JSON_LIMIT_BYTES = 64 * 1024
ALLOW_QUERY_TOKEN = os.environ.get("ALLOW_QUERY_TOKEN", "").strip().lower() in {"1", "true", "yes", "on"}
HEAVY_SCAN_SEMAPHORE = asyncio.Semaphore(4)
CSP_HEADER = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"

app = FastAPI(title="Midnight Protocol", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)


class PayloadTooLargeError(ValueError):
    """Тело запроса превысило установленный лимит."""


class SlidingWindowRateLimiter:
    """Легковесный in-memory sliding-window limiter с ограничением числа IP."""

    def __init__(self, max_keys: int = 2000) -> None:
        self.max_keys = max_keys
        self._data: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, limit: int, window_seconds: float) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            timestamps = self._data.get(key)
            if timestamps is None:
                self._prune_locked(cutoff)
                timestamps = []
                self._data[key] = timestamps
            else:
                timestamps[:] = [ts for ts in timestamps if ts > cutoff]

            if len(timestamps) >= limit:
                oldest = timestamps[0] if timestamps else now
                retry_after = max(1, int(window_seconds - (now - oldest)) + 1)
                return False, retry_after
            timestamps.append(now)
            return True, 0

    def _prune_locked(self, cutoff: float) -> None:
        for key, timestamps in list(self._data.items()):
            timestamps[:] = [ts for ts in timestamps if ts > cutoff]
            if not timestamps:
                del self._data[key]
        if len(self._data) < self.max_keys:
            return
        ordered = sorted(self._data.items(), key=lambda item: item[1][-1] if item[1] else 0.0)
        for old_key, _ in ordered[: max(1, self.max_keys // 4)]:
            self._data.pop(old_key, None)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()


rate_limiter = SlidingWindowRateLimiter(max_keys=2000)
SCAN_RATE_LIMIT = (60, 60.0)       # 60 scan-запросов в минуту
AUTH_RATE_LIMIT = (15, 5 * 60.0)   # 15 попыток входа за 5 минут
SCAN_ENDPOINTS = {
    "/api/scan",
    "/api/eml/analyze",
    "/api/email-security",
    "/api/headers/scan",
    "/api/osint/lookup",
}


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value.strip().strip("[]"))
    except ValueError:
        return None


def _is_trusted_proxy(host: str) -> bool:
    ip = _parse_ip(host)
    if ip is None:
        return False
    if ip.is_loopback:
        return True
    for item in os.environ.get("TRUSTED_PROXIES", "").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            if "/" in item:
                if ip in ipaddress.ip_network(item, strict=False):
                    return True
            elif ip == ipaddress.ip_address(item):
                return True
        except ValueError:
            continue
    return False


def _client_ip(request: Request) -> str:
    peer = (request.client.host if request.client else "unknown")
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded and _is_trusted_proxy(peer):
        hops = [hop.strip() for hop in forwarded.split(",") if hop.strip()]
        # XFF-controlled client-supplied entries доверяются только за trusted proxy.
        # Берём самый правый недоверенный hop: левый элемент легко подделывается.
        for hop in reversed(hops):
            if not _is_trusted_proxy(hop):
                return hop[:100]
        if hops:
            return hops[0][:100]
    return peer[:100]


def _rate_limit_rule(path: str) -> tuple[str, int, float] | None:
    if path == "/api/auth":
        limit, window = AUTH_RATE_LIMIT
        return "auth", limit, window
    if path in SCAN_ENDPOINTS:
        limit, window = SCAN_RATE_LIMIT
        return "scan", limit, window
    return None


async def heavy_scan_guard():
    """Не более четырёх одновременных тяжёлых scan/upload-операций."""
    async with HEAVY_SCAN_SEMAPHORE:
        yield


# ---------------------------------------------------------------------------
# Авторизация (совместимость с app.py 1.x)
# ---------------------------------------------------------------------------

def _auth_required() -> bool:
    return bool(ACCESS_TOKEN) or ACCESS_TOKEN_REQUIRED


def _token_matches(value: str) -> bool:
    # hmac.compare_digest для str требует ASCII: кириллица в заголовке давала TypeError → 500 вместо 401
    return hmac.compare_digest(value.encode("utf-8"), ACCESS_TOKEN.encode("utf-8"))


def _is_authorized(request: Request) -> bool:
    if not ACCESS_TOKEN:
        # Токен не настроен вовсе (совместимость с app.py 1.x, локальный запуск) — доступ открыт.
        # Токен задан, но не прочитан (нет файла, нет прав) — доступ закрыт.
        return not ACCESS_TOKEN_REQUIRED
    hdr = request.headers.get("X-Access-Token", "")
    if hdr and _token_matches(hdr):
        return True
    cookie_token = request.cookies.get("mp_token", "")
    if cookie_token and _token_matches(cookie_token):
        return True
    return False


def _unauthorized() -> JSONResponse:
    return _json({"error": "Требуется авторизация"}, status=401)


def _json(payload: Any, status: int = 200, extra_headers: dict[str, str] | None = None) -> JSONResponse:
    resp = JSONResponse(payload, status_code=status)
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Content-Security-Policy"] = CSP_HEADER
    for k, v in (extra_headers or {}).items():
        resp.headers[k] = v
    return resp


def _is_secure_request(request: Request) -> bool:
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
    return request.url.scheme == "https" or forwarded_proto == "https"


def _token_cookie(value: str, secure: bool = False) -> str:
    cookie = f"mp_token={value}; HttpOnly; SameSite=Lax; Path=/"
    if secure:
        cookie += "; Secure"
    return cookie


def _apply_security_headers(request: Request, response: Response) -> None:
    if request.url.path.startswith(("/api", "/health")):
        response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Content-Security-Policy", CSP_HEADER)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    token_param = request.query_params.get("token")
    valid_query_token = bool(ALLOW_QUERY_TOKEN and ACCESS_TOKEN and token_param and hmac.compare_digest(token_param, ACCESS_TOKEN))

    # Legacy-режим ALLOW_QUERY_TOKEN: валидный token в корневом URL переводится
    # в HttpOnly-cookie, а сам ?token= удаляется редиректом до загрузки JS.
    if request.method == "GET" and request.url.path == "/" and valid_query_token:
        response = RedirectResponse("/", status_code=303)
        response.headers["Set-Cookie"] = _token_cookie(ACCESS_TOKEN, secure=_is_secure_request(request))
        _apply_security_headers(request, response)
        return response

    rule = _rate_limit_rule(request.url.path)
    if rule is not None:
        bucket, limit, window = rule
        allowed, retry_after = rate_limiter.hit(f"{bucket}:{_client_ip(request)}", limit, window)
        if not allowed:
            return _json(
                {"error": f"Слишком много запросов. Повторите через {retry_after} сек."},
                status=429,
                extra_headers={"Retry-After": str(retry_after)},
            )

    response = await call_next(request)
    # В opt-in legacy-режиме ?token= допускается и на других страницах,
    # но корневой переход выше уже очищает URL сразу на сервере.
    if valid_query_token:
        response.headers["Set-Cookie"] = _token_cookie(ACCESS_TOKEN, secure=_is_secure_request(request))
    _apply_security_headers(request, response)
    return response


@app.exception_handler(SsrfError)
async def ssrf_handler(_request: Request, exc: SsrfError) -> JSONResponse:
    return _json({"error": f"Запрос отклонён политикой безопасности: {exc}"}, status=400)


@app.exception_handler(PayloadTooLargeError)
async def payload_too_large_handler(_request: Request, exc: PayloadTooLargeError) -> JSONResponse:
    return _json({"error": str(exc)}, status=413)


@app.exception_handler(ValueError)
async def value_error_handler(_request: Request, exc: ValueError) -> JSONResponse:
    return _json({"error": str(exc)}, status=400)


# ---------------------------------------------------------------------------
# Потоковое чтение тел запросов
# ---------------------------------------------------------------------------

async def _read_upload_limited(file: UploadFile, max_bytes: int) -> bytes:
    data = bytearray()
    while True:
        chunk = await file.read(UPLOAD_CHUNK_BYTES)
        if not chunk:
            break
        if len(data) + len(chunk) > max_bytes:
            raise PayloadTooLargeError(f"Размер файла должен быть не более {max_bytes // (1024 * 1024)} МБ")
        data.extend(chunk)
    return bytes(data)


def _format_size_limit(max_bytes: int) -> str:
    if max_bytes < 1024 * 1024:
        return f"{max(1, max_bytes // 1024)} КБ"
    return f"{max_bytes // (1024 * 1024)} МБ"


async def _read_request_limited(request: Request, max_bytes: int, label: str = "Файл") -> bytes:
    data = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        if len(data) + len(chunk) > max_bytes:
            raise PayloadTooLargeError(f"Размер объекта «{label}» должен быть не более {_format_size_limit(max_bytes)}")
        data.extend(chunk)
    return bytes(data)


async def _read_json_limited(request: Request, max_bytes: int) -> Any:
    raw = await _read_request_limited(request, max_bytes, "JSON")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("Некорректный JSON")
    if not isinstance(data, dict):
        raise ValueError("Ожидается JSON-объект")
    return data


# ---------------------------------------------------------------------------
# Служебные эндпоинты
# ---------------------------------------------------------------------------

@app.get("/health")
async def health() -> dict[str, Any]:
    return {"ok": True, "service": "midnight-protocol", "version": __version__}


@app.post("/api/auth")
async def api_auth(request: Request) -> JSONResponse:
    data = await _read_json_limited(request, AUTH_JSON_LIMIT_BYTES)
    token = str((data or {}).get("token", ""))
    if ACCESS_TOKEN:
        if not _token_matches(token):
            return _json({"error": "Неверный токен"}, status=401)
        return _json({"ok": True}, extra_headers={"Set-Cookie": _token_cookie(ACCESS_TOKEN, secure=_is_secure_request(request))})
    if ACCESS_TOKEN_REQUIRED:
        # Файл/переменная токена заданы, но токен не прочитан: входа нет, пока администратор не восстановит его
        return _json({"error": "Токен доступа не настроен на сервере"}, status=401)
    return _json({"ok": True})


@app.get("/api/auth/status")
async def api_auth_status(request: Request) -> JSONResponse:
    return _json({"authorized": _is_authorized(request), "auth_required": _auth_required()})


@app.post("/api/logout")
async def api_logout(request: Request) -> JSONResponse:
    secure = "; Secure" if _is_secure_request(request) else ""
    return _json({"ok": True}, extra_headers={"Set-Cookie": f"mp_token=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure}"})


# ---------------------------------------------------------------------------
# IoC-анализатор артефактов (контракт app.py 1.x)
# ---------------------------------------------------------------------------

@app.post("/api/scan")
async def api_scan(request: Request, file: UploadFile | None = None, _guard: Any = Depends(heavy_scan_guard)) -> JSONResponse:
    if not _is_authorized(request):
        return _unauthorized()

    filename = "artifact.bin"
    if file is not None:
        filename = file.filename or filename
        raw = await _read_upload_limited(file, MAX_UPLOAD_BYTES)
    else:
        content_type = request.headers.get("content-type", "")
        if "multipart/form-data" in content_type:
            return _json({"error": "Файл не передан"}, status=400)
        raw = await _read_request_limited(request, MAX_UPLOAD_BYTES, "файл")
        disposition = request.headers.get("x-filename")
        if disposition:
            filename = disposition

    if not raw:
        return _json({"error": "Файл не передан или пуст"}, status=400)

    try:
        report = await asyncio.to_thread(ioc.analyze_artifact, filename, raw)
    except ValueError as err:
        return _json({"error": str(err)}, status=400)
    return _json(report)


# ---------------------------------------------------------------------------
# Анализ писем .eml / .msg
# ---------------------------------------------------------------------------

@app.post("/api/eml/analyze")
async def api_eml_analyze(request: Request, file: UploadFile | None = None, _guard: Any = Depends(heavy_scan_guard)) -> JSONResponse:
    if not _is_authorized(request):
        return _unauthorized()

    filename = "message.eml"
    raw: bytes | None = None
    if file is not None:
        filename = file.filename or filename
        raw = await _read_upload_limited(file, MAX_UPLOAD_BYTES)
    else:
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            raw_json = await _read_request_limited(request, MAX_UPLOAD_BYTES, "JSON")
            try:
                data = json.loads(raw_json.decode("utf-8", errors="replace"))
            except Exception:
                return _json({"error": "Некорректный JSON"}, status=400)
            text = (data or {}).get("raw")
            if not isinstance(text, str) or not text.strip():
                return _json({"error": "Передайте письмо в поле raw"}, status=400)
            raw = text.encode("utf-8", errors="replace")
            filename = (data or {}).get("filename") or filename
        else:
            raw = await _read_request_limited(request, MAX_UPLOAD_BYTES, "письмо")

    if not raw:
        return _json({"error": "Письмо не передано или пусто"}, status=400)

    try:
        report = await asyncio.to_thread(eml.analyze_eml, raw, filename)
    except ValueError as err:
        return _json({"error": str(err)}, status=400)
    return _json(report)


# ---------------------------------------------------------------------------
# Почтовая безопасность домена
# ---------------------------------------------------------------------------

@app.post("/api/email-security")
async def api_email_security(request: Request, _guard: Any = Depends(heavy_scan_guard)) -> JSONResponse:
    if not _is_authorized(request):
        return _unauthorized()
    data = await _read_json_limited(request, JSON_LIMIT_BYTES)
    domain = (data or {}).get("domain")
    if not domain:
        return _json({"error": "Передайте домен, email или URL в поле domain"}, status=400)
    selectors = (data or {}).get("selectors") or []
    if not isinstance(selectors, list):
        return _json({"error": "selectors должен быть списком строк"}, status=400)
    result = await email_security.audit_domain(str(domain), [str(s) for s in selectors][:5])
    return _json(result)


# ---------------------------------------------------------------------------
# Сканер HTTP-заголовков
# ---------------------------------------------------------------------------

@app.post("/api/headers/scan")
async def api_headers_scan(request: Request, _guard: Any = Depends(heavy_scan_guard)) -> JSONResponse:
    if not _is_authorized(request):
        return _unauthorized()
    data = await _read_json_limited(request, JSON_LIMIT_BYTES)
    url = (data or {}).get("url")
    if not url:
        return _json({"error": "Передайте адрес сайта в поле url"}, status=400)
    result = await headers_tool.scan_headers(str(url))
    return _json(result)


# ---------------------------------------------------------------------------
# OSINT Lookup
# ---------------------------------------------------------------------------

@app.post("/api/osint/lookup")
async def api_osint_lookup(request: Request, _guard: Any = Depends(heavy_scan_guard)) -> JSONResponse:
    if not _is_authorized(request):
        return _unauthorized()
    data = await _read_json_limited(request, JSON_LIMIT_BYTES)
    indicator = (data or {}).get("indicator")
    if not indicator:
        return _json({"error": "Передайте индикатор в поле indicator"}, status=400)
    result = await osint.lookup(str(indicator))
    return _json(result)


# ---------------------------------------------------------------------------
# Справочник портов
# ---------------------------------------------------------------------------

@app.get("/api/ports")
async def api_ports(
    q: str | None = None,
    protocol: str | None = None,
    category: str | None = None,
    range: str | None = None,  # noqa: A002 — часть публичного API
    risk: str | None = None,
    sort: str = "port",
    limit: int = 50,
    offset: int = 0,
    format: str | None = None,  # noqa: A002
    request: Request = None,  # type: ignore[assignment]
) -> Response:
    if not _is_authorized(request):
        return _unauthorized()
    limit = max(1, min(int(limit), 500))
    offset = max(0, int(offset))

    if format == "csv":
        entries = ports_tool.filter_all(q=q, protocol=protocol, category=category, range_filter=range, risk=risk)
        csv_text = ports_tool.export_csv(entries)
        resp = PlainTextResponse(csv_text, media_type="text/csv; charset=utf-8")
        resp.headers["Content-Disposition"] = "attachment; filename=midnight-ports.csv"
        return resp
    if format == "json":
        entries = ports_tool.filter_all(q=q, protocol=protocol, category=category, range_filter=range, risk=risk)
        ds = ports_tool.load_dataset()
        return _json({"attribution": ds.get("attribution"), "license": ds.get("license"), "count": len(entries), "ports": entries})

    result = ports_tool.search_ports(q=q, protocol=protocol, category=category, range_filter=range, risk=risk, sort=sort, limit=limit, offset=offset)
    return _json(result)


@app.get("/api/ports/{port}")
async def api_port_detail(port: int, request: Request) -> JSONResponse:
    if not _is_authorized(request):
        return _unauthorized()
    entry = ports_tool.get_port(port)
    if entry is None:
        return _json({"error": f"Порт {port} не найден в справочнике"}, status=404)
    return _json(entry)


# ---------------------------------------------------------------------------
# Статические каталоги данных для браузерных инструментов
# ---------------------------------------------------------------------------

@app.get("/api/data/lolbas")
async def api_lolbas(request: Request) -> JSONResponse:
    if not _is_authorized(request):
        return _unauthorized()
    payload = json.loads((DATA_DIR / "lolbas.json").read_text(encoding="utf-8"))
    return _json(payload)


@app.get("/api/data/revshells")
async def api_revshells(request: Request) -> JSONResponse:
    if not _is_authorized(request):
        return _unauthorized()
    payload = json.loads((DATA_DIR / "revshells.json").read_text(encoding="utf-8"))
    return _json(payload)


# ---------------------------------------------------------------------------
# Статика интерфейса
# ---------------------------------------------------------------------------

@app.get("/")
async def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html", media_type="text/html")


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
