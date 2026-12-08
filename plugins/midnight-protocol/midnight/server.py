"""FastAPI-приложение Midnight Protocol 2.0.

Запуск: uvicorn midnight.server:app (WORKDIR /srv/midnight — см. Dockerfile).
Важно: старые версии панели могут монтировать /app/app.py поверх контейнера,
поэтому весь код живёт в /srv/midnight и не зависит от /app.
"""
from __future__ import annotations

import hmac
import json
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .security import MAX_UPLOAD_BYTES, SsrfError, headers_cache, emailsec_cache, osint_cache  # noqa: F401  (кэши инициализируются при импорте)
from .tools import ioc, eml, email_security, headers as headers_tool, osint, ports as ports_tool

ACCESS_TOKEN = os.environ.get("ACCESS_TOKEN", "").strip()
STATIC_DIR = Path(__file__).resolve().parent / "static"
DATA_DIR = Path(__file__).resolve().parent / "data"

app = FastAPI(title="Midnight Protocol", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)


# ---------------------------------------------------------------------------
# Авторизация (совместимость с app.py 1.x)
# ---------------------------------------------------------------------------

def _is_authorized(request: Request) -> bool:
    if not ACCESS_TOKEN:
        return True
    hdr = request.headers.get("X-Access-Token", "")
    if hdr and hmac.compare_digest(hdr, ACCESS_TOKEN):
        return True
    cookie_token = request.cookies.get("mp_token", "")
    if cookie_token and hmac.compare_digest(cookie_token, ACCESS_TOKEN):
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
    for k, v in (extra_headers or {}).items():
        resp.headers[k] = v
    return resp


def _token_cookie(value: str) -> str:
    return f"mp_token={value}; HttpOnly; SameSite=Lax; Path=/"


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    # ?token=... на любой странице устанавливает cookie и пропускает запрос
    token_param = request.query_params.get("token")
    response = await call_next(request)
    if ACCESS_TOKEN and token_param and hmac.compare_digest(token_param, ACCESS_TOKEN):
        response.headers["Set-Cookie"] = _token_cookie(ACCESS_TOKEN)
    if request.url.path.startswith(("/api", "/health")):
        response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


@app.exception_handler(SsrfError)
async def ssrf_handler(_request: Request, exc: SsrfError) -> JSONResponse:
    return _json({"error": f"Запрос отклонён политикой безопасности: {exc}"}, status=400)


@app.exception_handler(ValueError)
async def value_error_handler(_request: Request, exc: ValueError) -> JSONResponse:
    return _json({"error": str(exc)}, status=400)


# ---------------------------------------------------------------------------
# Служебные эндпоинты
# ---------------------------------------------------------------------------

@app.get("/health")
async def health() -> dict[str, Any]:
    return {"ok": True, "service": "midnight-protocol", "version": __version__}


@app.post("/api/auth")
async def api_auth(request: Request) -> JSONResponse:
    try:
        data = await request.json()
    except Exception:
        return _json({"error": "Некорректный JSON"}, status=400)
    token = str((data or {}).get("token", ""))
    if not ACCESS_TOKEN or hmac.compare_digest(token, ACCESS_TOKEN):
        extra = {"Set-Cookie": _token_cookie(ACCESS_TOKEN)} if ACCESS_TOKEN else None
        return _json({"ok": True}, extra_headers=extra)
    return _json({"error": "Неверный токен"}, status=401)


@app.get("/api/auth/status")
async def api_auth_status(request: Request) -> JSONResponse:
    return _json({"authorized": _is_authorized(request), "auth_required": bool(ACCESS_TOKEN)})


@app.post("/api/logout")
async def api_logout() -> JSONResponse:
    return _json({"ok": True}, extra_headers={"Set-Cookie": "mp_token=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"})


# ---------------------------------------------------------------------------
# IoC-анализатор артефактов (контракт app.py 1.x)
# ---------------------------------------------------------------------------

@app.post("/api/scan")
async def api_scan(request: Request, file: UploadFile | None = None) -> JSONResponse:
    if not _is_authorized(request):
        return _unauthorized()

    filename = "artifact.bin"
    if file is not None:
        filename = file.filename or filename
        raw = await file.read()
    else:
        content_type = request.headers.get("content-type", "")
        if "multipart/form-data" in content_type:
            return _json({"error": "Файл не передан"}, status=400)
        raw = await request.body()
        disposition = request.headers.get("x-filename")
        if disposition:
            filename = disposition

    if not raw:
        return _json({"error": "Файл не передан или пуст"}, status=400)
    if len(raw) > MAX_UPLOAD_BYTES:
        return _json({"error": f"Размер файла должен быть не более {MAX_UPLOAD_BYTES // (1024 * 1024)} МБ"}, status=413)

    try:
        report = ioc.analyze_artifact(filename, raw)
    except ValueError as err:
        return _json({"error": str(err)}, status=400)
    return _json(report)


# ---------------------------------------------------------------------------
# Анализ писем .eml / .msg
# ---------------------------------------------------------------------------

@app.post("/api/eml/analyze")
async def api_eml_analyze(request: Request, file: UploadFile | None = None) -> JSONResponse:
    if not _is_authorized(request):
        return _unauthorized()

    filename = "message.eml"
    raw: bytes | None = None
    if file is not None:
        filename = file.filename or filename
        raw = await file.read()
    else:
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type:
            try:
                data = await request.json()
            except Exception:
                return _json({"error": "Некорректный JSON"}, status=400)
            text = (data or {}).get("raw")
            if not isinstance(text, str) or not text.strip():
                return _json({"error": "Передайте письмо в поле raw"}, status=400)
            raw = text.encode("utf-8", errors="replace")
            filename = (data or {}).get("filename") or filename
        else:
            raw = await request.body()

    if not raw:
        return _json({"error": "Письмо не передано или пусто"}, status=400)
    if len(raw) > MAX_UPLOAD_BYTES:
        return _json({"error": f"Размер письма должен быть не более {MAX_UPLOAD_BYTES // (1024 * 1024)} МБ"}, status=413)

    try:
        report = eml.analyze_eml(raw, filename)
    except ValueError as err:
        return _json({"error": str(err)}, status=400)
    return _json(report)


# ---------------------------------------------------------------------------
# Почтовая безопасность домена
# ---------------------------------------------------------------------------

@app.post("/api/email-security")
async def api_email_security(request: Request) -> JSONResponse:
    if not _is_authorized(request):
        return _unauthorized()
    try:
        data = await request.json()
    except Exception:
        return _json({"error": "Некорректный JSON"}, status=400)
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
async def api_headers_scan(request: Request) -> JSONResponse:
    if not _is_authorized(request):
        return _unauthorized()
    try:
        data = await request.json()
    except Exception:
        return _json({"error": "Некорректный JSON"}, status=400)
    url = (data or {}).get("url")
    if not url:
        return _json({"error": "Передайте адрес сайта в поле url"}, status=400)
    result = await headers_tool.scan_headers(str(url))
    return _json(result)


# ---------------------------------------------------------------------------
# OSINT Lookup
# ---------------------------------------------------------------------------

@app.post("/api/osint/lookup")
async def api_osint_lookup(request: Request) -> JSONResponse:
    if not _is_authorized(request):
        return _unauthorized()
    try:
        data = await request.json()
    except Exception:
        return _json({"error": "Некорректный JSON"}, status=400)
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
