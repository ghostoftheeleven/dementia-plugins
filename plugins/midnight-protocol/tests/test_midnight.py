"""Тесты Midnight Protocol 2.0 — fastapi.testclient с моками сети/DNS."""
from __future__ import annotations

import io
import json
import os
import sys
import zipfile
from pathlib import Path

import pytest

os.environ["ACCESS_TOKEN"] = "test-secret-token"

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import dns.resolver  # noqa: E402
import httpx  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import midnight.security as security  # noqa: E402
import midnight.server as server_mod  # noqa: E402
from midnight.server import app, rate_limiter  # noqa: E402
from midnight.tools import ioc  # noqa: E402

TOKEN = "test-secret-token"
AUTH = {"X-Access-Token": TOKEN}


@pytest.fixture()
def client():
    return TestClient(app)


@pytest.fixture(autouse=True)
def clear_caches():
    security.headers_cache.clear()
    security.emailsec_cache.clear()
    security.osint_cache.clear()
    rate_limiter.clear()
    yield
    security.headers_cache.clear()
    security.emailsec_cache.clear()
    security.osint_cache.clear()
    rate_limiter.clear()


@pytest.fixture(autouse=True)
def fake_getaddrinfo(monkeypatch):
    """Все хосты резолвятся в публичный IP — тесты не зависят от реального DNS."""
    def _fake(host, port, *args, **kwargs):
        return [(2, 1, 6, "", ("93.184.216.34", port or 0))]
    monkeypatch.setattr(security.socket, "getaddrinfo", _fake)
    yield


# ---------------------------------------------------------------------------
# Фейковый HTTP-транспорт для safe_fetch / httpx
# ---------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, status=200, headers=None, body=b"", url="https://example.com/", chunks=None):
        self.status_code = status
        self.headers = httpx.Headers(headers or {})
        self.content = body
        self._chunks = chunks
        self.extensions: dict = {}
        self._url = url
        self.chunks_yielded = 0

    @property
    def is_redirect(self):
        return self.status_code in {301, 302, 303, 307, 308}

    @property
    def is_permanent_redirect(self):
        return self.status_code in {301, 308}

    async def aiter_bytes(self):
        if self._chunks is not None:
            for ch in self._chunks:
                self.chunks_yielded += 1
                yield ch
        elif self.content:
            self.chunks_yielded += 1
            yield self.content


class _FakeStreamCtx:
    def __init__(self, resp: FakeResponse):
        self._resp = resp

    async def __aenter__(self):
        return self._resp

    async def __aexit__(self, *args):
        return False


class FakeAsyncClient:
    """Подменяет httpx.AsyncClient; routes: {(method, host/path-prefix): FakeResponse}."""

    routes: dict = {}
    default: FakeResponse | None = None
    requests: list = []

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    def _match(self, method, url, headers=None, extensions=None):
        FakeAsyncClient.requests.append((method, url, headers or {}, extensions or {}))
        host = (headers or {}).get("Host", "")
        candidates = [url]
        if host:
            from urllib.parse import urlsplit, urlunsplit
            sp = urlsplit(url)
            candidates.append(urlunsplit((sp.scheme, host, sp.path, sp.query, "")))
            candidates.append(host)
        for key, resp in sorted(self.routes.items(), key=lambda kv: -len(kv[0])):
            if any(key in cand for cand in candidates):
                return resp
        if self.default is not None:
            return self.default
        return FakeResponse(status=200, headers={}, url=url)

    async def request(self, method, url, headers=None, extensions=None):
        return self._match(method, url, headers=headers, extensions=extensions)

    def stream(self, method, url, headers=None, extensions=None):
        return _FakeStreamCtx(self._match(method, url, headers=headers, extensions=extensions))

    async def get(self, url, headers=None):
        return await self.request("GET", url, headers=headers)


@pytest.fixture()
def fake_http(monkeypatch):
    FakeAsyncClient.routes = {}
    FakeAsyncClient.default = None
    FakeAsyncClient.requests = []
    monkeypatch.setattr(security.httpx, "AsyncClient", FakeAsyncClient)
    yield FakeAsyncClient
    FakeAsyncClient.routes = {}
    FakeAsyncClient.default = None


# ---------------------------------------------------------------------------
# /health и авторизация
# ---------------------------------------------------------------------------

def test_health_no_auth(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["service"] == "midnight-protocol"
    assert data["version"] == "2.0.6"
    assert "default-src 'self'" in resp.headers.get("content-security-policy", "")


def test_auth_required_without_token(client):
    resp = client.post("/api/scan", content=b"hello", headers={"Content-Type": "application/octet-stream"})
    assert resp.status_code == 401
    assert "авторизац" in resp.json()["error"].lower()


def test_auth_via_header(client):
    resp = client.post("/api/scan", content=b"hello world", headers={**AUTH, "Content-Type": "application/octet-stream"})
    assert resp.status_code == 200


def test_auth_via_post(client):
    resp = client.post("/api/auth", json={"token": TOKEN})
    assert resp.status_code == 200
    assert resp.json()["ok"] is True
    cookie = resp.headers.get("set-cookie", "")
    assert "mp_token=" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie
    assert "Path=/" in cookie


def test_auth_wrong_token(client):
    resp = client.post("/api/auth", json={"token": "wrong"})
    assert resp.status_code == 401
    assert "Неверный токен" in resp.json()["error"]


def test_auth_non_ascii_token_is_rejected(client):
    # hmac.compare_digest для str требует ASCII: кириллица давала TypeError → 500 вместо 401
    resp = client.post("/api/auth", json={"token": "тест"})
    assert resp.status_code == 401


def test_auth_fails_closed_when_configured_token_unreadable(monkeypatch):
    # Файл/переменная токена заданы, но токен не прочитан: сервис не должен открыться всем
    from starlette.requests import Request
    monkeypatch.setattr(server_mod, "ACCESS_TOKEN", "")
    monkeypatch.setattr(server_mod, "ACCESS_TOKEN_REQUIRED", True)
    request = Request({"type": "http", "method": "GET", "path": "/", "headers": [], "query_string": b""})
    assert server_mod._is_authorized(request) is False
    assert server_mod._auth_required() is True
    assert TestClient(app).post("/api/auth", json={"token": ""}).status_code == 401


def test_auth_query_token_disabled_by_default(client):
    resp = client.get(f"/?token={TOKEN}", follow_redirects=False)
    assert resp.status_code == 200
    assert "mp_token=" not in resp.headers.get("set-cookie", "")


def test_legacy_query_token_unicode_and_redirect(client, monkeypatch):
    monkeypatch.setattr(server_mod, "ALLOW_QUERY_TOKEN", True)
    invalid = client.get("/", params={"token": "привет"}, follow_redirects=False)
    assert invalid.status_code == 200
    assert "mp_token" not in invalid.cookies
    valid = client.get("/", params={"token": TOKEN}, follow_redirects=False)
    assert valid.status_code == 303
    assert valid.headers["location"] == "/"
    assert valid.cookies["mp_token"] == TOKEN


def test_auth_json_body_limit(client):
    resp = client.post("/api/auth", json={"token": TOKEN, "padding": "x" * (20 * 1024)})
    assert resp.status_code == 413


def _request_for_client_ip(host: str, xff: str = ""):
    from starlette.requests import Request
    headers = [(b"x-forwarded-for", xff.encode())] if xff else []
    return Request({
        "type": "http",
        "method": "POST",
        "path": "/api/auth",
        "headers": headers,
        "client": (host, 12345),
    })


def test_client_ip_ignores_xff_from_untrusted_peer():
    req = _request_for_client_ip("203.0.113.20", "198.51.100.1, 203.0.113.6")
    assert server_mod._client_ip(req) == "203.0.113.20"


def test_client_ip_trusted_proxy_uses_rightmost_untrusted_xff(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXIES", "203.0.113.6")
    req = _request_for_client_ip("127.0.0.1", "198.51.100.1, 203.0.113.6")
    assert server_mod._client_ip(req) == "198.51.100.1"
    req = _request_for_client_ip("127.0.0.1", "198.51.100.1, 192.0.2.7, 203.0.113.6")
    assert server_mod._client_ip(req) == "192.0.2.7"


def test_auth_secure_cookie_behind_https(client):
    resp = client.post("/api/auth", json={"token": TOKEN}, headers={"X-Forwarded-Proto": "https"})
    assert resp.status_code == 200
    assert "Secure" in resp.headers.get("set-cookie", "")


def test_safe_fetch_pins_ip_and_streams_limit(fake_http):
    import asyncio
    big_chunks = [b"x" * 1024 for _ in range(50)]
    resp_obj = FakeResponse(status=200, chunks=big_chunks, url="https://pin.example/")
    FakeAsyncClient.routes = {"pin.example": resp_obj}
    result = asyncio.run(security.safe_fetch("https://pin.example/test", max_body_bytes=2048))
    assert len(result["body"]) == 2048
    assert resp_obj.chunks_yielded <= 3
    method, pinned_url, hdrs, exts = FakeAsyncClient.requests[0]
    assert method == "GET"
    assert "93.184.216.34" in pinned_url
    assert hdrs["Host"] == "pin.example"
    assert exts.get("sni_hostname") == "pin.example"


def test_auth_cookie(client):
    client.cookies.set("mp_token", TOKEN)
    resp = client.post("/api/scan", content=b"data", headers={"Content-Type": "application/octet-stream"})
    assert resp.status_code == 200


def test_auth_status_and_logout(client):
    resp = client.get("/api/auth/status")
    assert resp.status_code == 200
    assert resp.json()["auth_required"] is True
    resp = client.post("/api/logout", headers=AUTH)
    assert resp.status_code == 200
    assert "Max-Age=0" in resp.headers.get("set-cookie", "")


# ---------------------------------------------------------------------------
# SSRF-защита
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("host", [
    "127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.1.1", "172.16.0.5",
    "localhost", "0.0.0.0", "[::1]",
])
def test_ssrf_headers_scan_blocked(client, fake_http, host):
    resp = client.post("/api/headers/scan", json={"url": f"http://{host}/"}, headers=AUTH)
    assert resp.status_code == 400
    assert "безопасност" in resp.json()["error"].lower()
    # ни один запрос не должен уйти наружу
    assert not FakeAsyncClient.requests


@pytest.mark.parametrize("host", ["127.0.0.1", "10.0.0.1", "169.254.169.254", "192.168.0.1", "::1"])
def test_ssrf_osint_private_ip_blocked(client, fake_http, host):
    resp = client.post("/api/osint/lookup", json={"indicator": host}, headers=AUTH)
    assert resp.status_code == 400
    assert "частн" in resp.json()["error"].lower() or "безопасност" in resp.json()["error"].lower() or "служебн" in resp.json()["error"].lower()
    assert not FakeAsyncClient.requests


def test_validate_public_host_ipv6_loopback():
    with pytest.raises(security.SsrfError):
        security.validate_public_host("::1")


def test_validate_public_host_ipv4_mapped():
    with pytest.raises(security.SsrfError):
        security.validate_public_host("::ffff:127.0.0.1")


def test_validate_public_host_ok():
    addrs = security.validate_public_host("93.184.216.34")
    assert addrs == ["93.184.216.34"]


def test_validate_public_host_async_resolves_outside_event_loop(monkeypatch):
    import asyncio
    import threading

    calls = []

    def _fake(host, port, *args, **kwargs):
        calls.append(threading.current_thread() is threading.main_thread())
        return [(2, 1, 6, "", ("93.184.216.34", port or 0))]

    monkeypatch.setattr(security.socket, "getaddrinfo", _fake)
    addrs = asyncio.run(security.validate_public_host_async("example.com"))
    assert addrs == ["93.184.216.34"]
    assert calls == [False]


def test_ssrf_redirect_chain_blocked(client, fake_http):
    """Редирект на приватный адрес должен отклоняться даже если исходный URL публичный."""
    FakeAsyncClient.routes = {
        "example.com": FakeResponse(status=302, headers={"location": "http://169.254.169.254/meta"}, url="http://example.com/"),
    }
    resp = client.post("/api/headers/scan", json={"url": "http://example.com/"}, headers=AUTH)
    assert resp.status_code == 400
    assert "безопасност" in resp.json()["error"].lower()


# ---------------------------------------------------------------------------
# /api/scan (IoC-анализатор)
# ---------------------------------------------------------------------------

def test_scan_clean_file(client):
    resp = client.post(
        "/api/scan",
        files={"file": ("notes.txt", b"just a normal log file\nnothing suspicious\n")},
    )
    # multipart без авторизации — 401
    assert resp.status_code == 401
    resp = client.post(
        "/api/scan",
        files={"file": ("notes.txt", b"just a normal log file\nnothing suspicious\n")},
        headers=AUTH,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == "clean"
    assert data["scanned_files"] == 1
    assert data["findings"] == []
    assert data["filename"] == "notes.txt"


def test_scan_raw_body(client):
    resp = client.post("/api/scan", content=b"plain content", headers={**AUTH, "Content-Type": "application/octet-stream"})
    assert resp.status_code == 200
    assert resp.json()["verdict"] == "clean"


def test_scan_ioc_domain(client):
    content = b"network log: connection to free247downloads.com detected at 12:00"
    resp = client.post(
        "/api/scan",
        files={"file": ("netlog.txt", content)},
        headers=AUTH,
    )
    data = resp.json()
    assert resp.status_code == 200
    assert data["verdict"] == "ioc_detected"
    assert any(f["indicator"] == "free247downloads.com" and f["family"] == "Pegasus" for f in data["findings"])


def test_scan_pegasus_path(client):
    content = b"/private/var/tmp/BridgeHead binary found"
    resp = client.post("/api/scan", files={"file": ("sys.log", content)}, headers=AUTH)
    data = resp.json()
    assert data["verdict"] == "ioc_detected"
    assert any(f["family"] == "Pegasus" for f in data["findings"])


def test_scan_zip_with_ioc(client):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("logs/dns.txt", "query for urlpush.net A")
        zf.writestr("logs/empty.txt", "nothing")
    resp = client.post("/api/scan", files={"file": ("dump.zip", buf.getvalue())}, headers=AUTH)
    data = resp.json()
    assert data["verdict"] == "ioc_detected"
    assert data["scanned_files"] == 2
    assert any("urlpush.net" in f["indicator"] for f in data["findings"])


def test_scan_zip_bomb_protection(client, monkeypatch):
    """Файл крупнее лимита распаковки пропускается и помечается truncated."""
    monkeypatch.setattr(ioc, "MAX_EXTRACTED_BYTES", 100)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("big.bin", b"A" * 5000)
    resp = client.post("/api/scan", files={"file": ("bomb.zip", buf.getvalue())}, headers=AUTH)
    data = resp.json()
    assert resp.status_code == 200
    assert data["truncated"] is True
    assert data["scanned_files"] == 0



def test_scan_zip_large_member_streamed_without_text_materialization(client):
    payload = (b"A" * (ioc.MAX_TEXT_SCAN_BYTES + 128 * 1024))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("large.log", payload)
    resp = client.post("/api/scan", files={"file": ("large.zip", buf.getvalue())}, headers=AUTH)
    data = resp.json()
    assert resp.status_code == 200
    assert data["scanned_files"] == 1
    assert data["total_bytes"] == len(payload)
    assert data["truncated"] is False


def test_scan_bad_zip(client):
    resp = client.post("/api/scan", files={"file": ("broken.zip", b"not a zip at all")}, headers=AUTH)
    assert resp.status_code == 400
    assert "ZIP" in resp.json()["error"]


# ---------------------------------------------------------------------------
# /api/eml/analyze
# ---------------------------------------------------------------------------

def _make_test_eml() -> bytes:
    boundary = "----testboundary"
    exe_content = b"MZ" + b"\x90" * 200
    import base64
    exe_b64 = base64.b64encode(exe_content).decode()
    lines = [
        "From: \"Support\" <support@bank-example.com>",
        "To: victim@example.org",
        "Reply-To: attacker@evil-corp.net",
        "Return-Path: <bounce@evil-corp.net>",
        "Subject: =?utf-8?q?=D0=A1=D1=80=D0=BE=D1=87=D0=BD=D0=BE?=: verify your account",
        "Date: Mon, 01 Dec 2026 10:00:00 +0000",
        "Message-ID: <abc123@evil-corp.net>",
        "Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=evil-corp.net; dkim=pass; dmarc=fail",
        "DKIM-Signature: v=1; a=rsa-sha256; d=evil-corp.net; s=evilselector; bh=xxx; b=yyy",
        "Received: from mail.evil-corp.net (mail.evil-corp.net [198.51.100.23]) by mx.example.org with ESMTP id abc; Mon, 01 Dec 2026 09:59:50 +0000",
        "Received: from [192.0.2.5] by mail.evil-corp.net with SMTP; Mon, 01 Dec 2026 09:59:00 +0000",
        "MIME-Version: 1.0",
        f"Content-Type: multipart/mixed; boundary=\"{boundary}\"",
        "",
        f"--{boundary}",
        "Content-Type: text/plain; charset=utf-8",
        "",
        "Please verify at https://free247downloads.com/login and http://192.0.2.99/verify now!",
        f"--{boundary}",
        "Content-Type: text/html; charset=utf-8",
        "",
        "<html><body><a href='https://evil-corp.net/xn--80ak6aa92e.com'>click</a></body></html>",
        f"--{boundary}",
        "Content-Type: application/pdf; name=\"invoice.pdf\"",
        "Content-Disposition: attachment; filename=\"invoice.pdf\"",
        "Content-Transfer-Encoding: base64",
        "",
        exe_b64,
        f"--{boundary}--",
    ]
    return "\r\n".join(lines).encode("utf-8")


def test_eml_analyze_full(client):
    eml_bytes = _make_test_eml()
    resp = client.post("/api/eml/analyze", files={"file": ("phish.eml", eml_bytes)}, headers=AUTH)
    assert resp.status_code == 200
    data = resp.json()

    # Конверт
    assert data["envelope"]["from"] is not None
    assert "bank-example.com" in data["envelope"]["from"]
    assert "evil-corp.net" in data["envelope"]["reply_to"]

    # Несоответствия
    assert "from_reply_to" in data["mismatches"]
    assert "from_return_path" in data["mismatches"]

    # Аутентификация
    auth = data["authentication"]
    assert auth["spf"] == "fail"
    assert auth["dmarc"] == "fail"
    assert auth["dkim_signatures"][0]["domain"] == "evil-corp.net"
    assert auth["dkim_signatures"][0]["selector"] == "evilselector"

    # Цепочка Received
    assert len(data["received_chain"]) == 2
    assert data["received_chain"][0]["from"] == "mail.evil-corp.net"
    assert any("198.51.100.23" in (data["received_chain"][0].get("ips") or []) for _ in [1])

    # Тела
    assert "free247downloads.com" in data["text_body"]
    assert "<html>" in data["html_body"]

    # Вложения: подмена расширения
    assert len(data["attachments"]) == 1
    att = data["attachments"][0]
    assert att["filename"] == "invoice.pdf"
    assert att["declared_mime"] == "application/pdf"
    assert att["real_family"] == "executable"
    assert att["extension_spoofed"] is True
    assert len(att["sha256"]) == 64
    assert len(att["md5"]) == 32
    assert len(att["sha1"]) == 40

    # URL и IoC
    assert any("free247downloads.com" in u for u in data["urls"])
    assert any(h["family"] == "Pegasus" for h in data["ioc_hits"])

    # Оценка и русские объяснения
    assert data["phishing_score"] >= 60
    assert len(data["signals"]) >= 4
    for sig in data["signals"]:
        assert sig["explanation"]
        assert any("а" <= ch <= "я" or ch == "ё" for ch in sig["explanation"].lower()), sig


def test_eml_quishing_qr_detection(client):
    """QR-код с URL в изображении-вложении должен детектироваться (если pyzbar доступен)."""
    import midnight.tools.eml as eml_mod
    if eml_mod.zbar_decode is None:
        pytest.skip("pyzbar/libzbar недоступен в этом окружении")
    import qrcode
    qr = qrcode.make("https://evil-qr.example/login")
    buf = io.BytesIO()
    qr.save(buf, format="PNG")
    import base64
    png_b64 = base64.b64encode(buf.getvalue()).decode()
    boundary = "----qrtest"
    eml = (
        "From: a@example.com\r\nTo: b@example.com\r\nSubject: scan me\r\n"
        "Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\r\n"
        f"Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
        f"--{boundary}\r\nContent-Type: text/plain\r\n\r\nscan the QR\r\n"
        f"--{boundary}\r\nContent-Type: image/png; name=\"qr.png\"\r\n"
        "Content-Disposition: attachment; filename=\"qr.png\"\r\n"
        f"Content-Transfer-Encoding: base64\r\n\r\n{png_b64}\r\n--{boundary}--\r\n"
    ).encode()
    resp = client.post("/api/eml/analyze", files={"file": ("qr.eml", eml)}, headers=AUTH)
    data = resp.json()
    assert resp.status_code == 200
    assert data["qr_codes"], "QR-код должен быть найден"
    assert data["qr_codes"][0]["data"] == "https://evil-qr.example/login"
    assert any(s["key"] == "quishing_qr" for s in data["signals"])


def test_eml_analyze_json_raw(client):
    eml_bytes = _make_test_eml()
    resp = client.post("/api/eml/analyze", json={"raw": eml_bytes.decode("utf-8")}, headers=AUTH)
    assert resp.status_code == 200
    assert resp.json()["format"] == "eml"


def test_eml_analyze_clean(client):
    clean = (
        "From: alice@example.com\r\nTo: bob@example.com\r\n"
        "Subject: Hello\r\nDate: Mon, 01 Dec 2026 10:00:00 +0000\r\n"
        "Authentication-Results: mx; spf=pass; dkim=pass; dmarc=pass\r\n"
        "\r\nJust a friendly hello.\r\n"
    ).encode()
    resp = client.post("/api/eml/analyze", files={"file": ("clean.eml", clean)}, headers=AUTH)
    data = resp.json()
    assert resp.status_code == 200
    assert data["phishing_score"] < 30
    assert data["attachments"] == []


def test_msg_analyze_serializes_datetime_and_embedded_attachment(client, monkeypatch):
    from datetime import datetime, timezone
    from email.message import Message
    import midnight.tools.eml as eml_mod

    hdr = Message()
    hdr["Reply-To"] = "attacker@evil.example"
    hdr["Return-Path"] = "bounce@other.example"
    hdr["Authentication-Results"] = "mx; spf=fail; dkim=none; dmarc=fail"
    hdr["Received"] = "from mail.evil.example ([198.51.100.7]) by mx.corp.local; Wed, 16 Dec 2026 00:03:38 +0300"

    class FakeAttachment:
        def __init__(self, name, mimetype, data):
            self.longFilename = name
            self.shortFilename = name
            self.mimetype = mimetype
            self.data = data

    class FakeMsg:
        sender = "CEO <ceo@corp.example>"
        to = "user@corp.example"
        cc = None
        subject = "Срочно: оплатить счёт"
        date = datetime(2026, 12, 16, 0, 3, 38, tzinfo=timezone.utc)
        messageId = "<msg-1@corp.example>"
        body = "Перейдите по ссылке http://198.51.100.9/pay"
        htmlBody = b"<html><body><a href='https://example.com'>ok</a></body></html>"
        header = hdr
        attachments = [
            FakeAttachment("note.txt", "text/plain", b"hello"),
            FakeAttachment("nested.msg", "application/vnd.ms-outlook", object()),
        ]

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class FakeExtractMsg:
        @staticmethod
        def openMsg(_stream):
            return FakeMsg()

    monkeypatch.setattr(eml_mod, "extract_msg", FakeExtractMsg)

    ole_stub = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64
    resp = client.post("/api/eml/analyze", files={"file": ("sample.msg", ole_stub)}, headers=AUTH)
    assert resp.status_code == 200
    data = resp.json()
    assert data["format"] == "msg"
    assert data["envelope"]["date"] == "2026-12-16T00:03:38+00:00"
    assert len(data["attachments"]) == 2
    assert data["attachments"][1]["filename"] == "nested.msg"
    keys = {s["key"] for s in data["signals"]}
    assert {"from_reply_to_mismatch", "spf_fail", "dmarc_fail", "suspicious_urls", "urgency_subject"} <= keys


def test_msg_analyze_corrupted_returns_400_json(client):
    resp = client.post("/api/eml/analyze", files={"file": ("broken.msg", b"not-an-ole-msg")}, headers=AUTH)
    assert resp.status_code == 400
    assert "error" in resp.json()
    assert ".msg" in resp.json()["error"]


# ---------------------------------------------------------------------------
# /api/email-security — мок DNS
# ---------------------------------------------------------------------------

def _dns_mock_factory(records: dict):
    """records: {(name, rtype): [строки]}. TXT-строки — как есть."""
    class FakeRdata:
        def __init__(self, raw, rtype):
            self._raw = raw
            self._rtype = rtype
            if rtype == "MX":
                pref, host = raw.split(" ", 1)
                self.preference = int(pref)
                self.exchange = host
            if rtype == "TXT":
                self.strings = [raw.encode()]

        def __str__(self):
            return self._raw

    def _resolve(name, rtype, *args, **kwargs):
        name = str(name).rstrip(".")
        key = (name, rtype)
        if key not in records:
            raise dns.resolver.NoAnswer()
        return [FakeRdata(raw, rtype) for raw in records[key]]

    return _resolve


def _patch_dns(monkeypatch, records):
    mock_resolve = _dns_mock_factory(records)
    monkeypatch.setattr(dns.resolver, "resolve", mock_resolve)
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", lambda self, name, rtype, *a, **kw: mock_resolve(name, rtype, *a, **kw))
    # модули используют dns.resolver.resolve или make_dns_resolver().resolve — патчим оба пути
    import midnight.tools.email_security as es
    import midnight.tools.osint as osint_mod
    monkeypatch.setattr(es.dns.resolver, "resolve", mock_resolve)
    monkeypatch.setattr(osint_mod.dns.resolver, "resolve", mock_resolve)


def test_email_security_strong_domain(client, monkeypatch):
    inc = "v=spf1 ip4:192.0.2.0/24 -all"
    records = {
        ("example.com", "MX"): ["10 mail.example.com"],
        ("example.com", "TXT"): ["v=spf1 include:_spf.example.com -all"],
        ("_spf.example.com", "TXT"): [inc],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100"],
        ("google._domainkey.example.com", "TXT"): ["v=DKIM1; k=rsa; p=" + "A" * 400],
    }
    _patch_dns(monkeypatch, records)
    resp = client.post("/api/email-security", json={"domain": "example.com"}, headers=AUTH)
    assert resp.status_code == 200
    data = resp.json()
    assert data["domain"] == "example.com"
    assert data["mx"][0]["host"] == "mail.example.com"
    assert data["spf"]["present"] is True
    assert data["spf"]["all_policy"] == "-all"
    assert data["dmarc"]["p"] == "reject"
    assert data["dkim"]["present"] is True
    keys = {f["key"]: f for f in data["findings"]}
    assert keys["dmarc"]["status"] == "pass"
    assert keys["spf_all"]["status"] == "pass"
    for f in data["findings"]:
        assert any("а" <= ch <= "я" or ch == "ё" for ch in f["detail"].lower())


def test_email_security_spf_too_many_lookups(client, monkeypatch):
    records = {
        ("example.com", "MX"): ["10 mail.example.com"],
        ("example.com", "TXT"): ["v=spf1 include:a.example.com include:b.example.com include:c.example.com include:d.example.com include:e.example.com include:f.example.com include:g.example.com include:h.example.com include:i.example.com include:j.example.com include:k.example.com -all"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none"],
    }
    _patch_dns(monkeypatch, records)
    resp = client.post("/api/email-security", json={"domain": "example.com"}, headers=AUTH)
    data = resp.json()
    assert data["spf"]["dns_lookups"] > 10
    keys = {f["key"]: f for f in data["findings"]}
    assert keys["spf_lookups"]["status"] == "fail"
    assert "RFC 7208" in keys["spf_lookups"]["detail"]
    assert keys["dmarc"]["status"] == "fail"  # p=none


def test_email_security_missing_everything(client, monkeypatch):
    _patch_dns(monkeypatch, {})
    resp = client.post("/api/email-security", json={"domain": "noemail.example"}, headers=AUTH)
    data = resp.json()
    assert resp.status_code == 200
    assert data["grade"] == "F"
    assert data["spf"]["present"] is False
    assert data["dmarc"]["present"] is False
    keys = {f["key"]: f for f in data["findings"]}
    assert keys["mx"]["status"] == "fail"
    assert keys["spf"]["status"] == "fail"


def test_email_security_extracts_domain_from_email(client, monkeypatch):
    records = {
        ("example.com", "MX"): ["10 mail.example.com"],
        ("example.com", "TXT"): ["v=spf1 -all"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:x@example.com"],
    }
    _patch_dns(monkeypatch, records)
    resp = client.post("/api/email-security", json={"domain": "user@example.com"}, headers=AUTH)
    assert resp.json()["domain"] == "example.com"


def test_email_security_dkim_weak_key(client, monkeypatch):
    # RSA-1024: DER-модуль 128 байт + небольшой экспонент
    modulus = b"\x00" + b"\xff" * 128
    exponent = b"\x01\x00\x01"
    def der_int(content):
        length = len(content)
        if length > 127:
            return b"\x02" + bytes([0x81, length]) + content
        return b"\x02" + bytes([length]) + content
    seq_content = der_int(modulus) + der_int(exponent)
    der = b"\x30" + bytes([0x81, len(seq_content)]) + seq_content
    import base64
    pval = base64.b64encode(der).decode()
    records = {
        ("example.com", "MX"): ["10 mail.example.com"],
        ("example.com", "TXT"): ["v=spf1 -all"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"],
        ("default._domainkey.example.com", "TXT"): [f"v=DKIM1; k=rsa; p={pval}"],
    }
    _patch_dns(monkeypatch, records)
    resp = client.post("/api/email-security", json={"domain": "example.com"}, headers=AUTH)
    data = resp.json()
    dkim_keys = [k for k in data["dkim"]["keys"] if k["selector"] == "default"]
    assert dkim_keys, "селектор default должен быть найден"
    assert dkim_keys[0]["bits"] == 1024
    keys = {f["key"]: f for f in data["findings"]}
    assert keys["dkim_weak"]["status"] == "warn"


def test_email_security_custom_selector(client, monkeypatch):
    import base64
    modulus = b"\x00" + b"\xff" * 256
    exponent = b"\x01\x00\x01"
    def der_len(length):
        if length > 255:
            return bytes([0x82, length >> 8, length & 0xFF])
        if length > 127:
            return bytes([0x81, length])
        return bytes([length])
    def der_int(content):
        return b"\x02" + der_len(len(content)) + content
    seq_content = der_int(modulus) + der_int(exponent)
    der = b"\x30" + der_len(len(seq_content)) + seq_content
    pval = base64.b64encode(der).decode()
    records = {
        ("example.com", "MX"): ["10 mail.example.com"],
        ("example.com", "TXT"): ["v=spf1 -all"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"],
        ("customsel._domainkey.example.com", "TXT"): [f"v=DKIM1; k=rsa; p={pval}"],
    }
    _patch_dns(monkeypatch, records)
    resp = client.post("/api/email-security", json={"domain": "example.com", "selectors": ["customsel"]}, headers=AUTH)
    data = resp.json()
    assert any(k["selector"] == "customsel" for k in data["dkim"]["keys"])
    assert data["dkim"]["keys"][0]["bits"] == 2048


# ---------------------------------------------------------------------------
# /api/headers/scan — мок HTTP
# ---------------------------------------------------------------------------

def _good_https_response(url="https://example.com/"):
    return FakeResponse(status=200, headers={
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "strict-transport-security": "max-age=63072000; includeSubDomains; preload",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "referrer-policy": "strict-origin-when-cross-origin",
        "permissions-policy": "camera=(), microphone=()",
    }, url=url)


def test_headers_scan_weak_site(client, fake_http):
    FakeAsyncClient.routes = {
        "https://weak.example/": FakeResponse(status=200, headers={
            "content-security-policy": "default-src * 'unsafe-inline' 'unsafe-eval'",
            "strict-transport-security": "max-age=3600",
            "x-content-type-options": "nosniff",
            "server": "nginx/1.18.0",
            "x-powered-by": "PHP/7.2.0",
            "set-cookie": "session=abc; Path=/",
        }, url="https://weak.example/"),
    }
    resp = client.post("/api/headers/scan", json={"url": "https://weak.example/"}, headers=AUTH)
    assert resp.status_code == 200
    data = resp.json()

    keys = [f["key"] for f in data["findings"]]
    assert "csp_unsafe_inline" in keys
    assert "csp_unsafe_eval" in keys
    assert "csp_wildcard" in keys
    assert "csp_no_frame_ancestors" in keys
    assert "hsts_short" in keys
    assert "xfo_missing" in keys
    assert "rp_missing" in keys
    assert "cookies_flags" in keys
    assert "version_leak" in keys
    assert data["version_leaks"]["server"] == "nginx/1.18.0"
    assert data["grade"] in {"C", "D", "F"}
    # конкретные строки заголовков для исправления
    fixes = [f["fix"] for f in data["findings"] if f["fix"]]
    assert any("max-age" in fix for fix in fixes)
    assert any("Content-Security-Policy" in fix for fix in fixes)


def test_headers_scan_strong_site(client, fake_http):
    FakeAsyncClient.routes = {
        "https://strong.example/": _good_https_response(),
        "http://strong.example/": FakeResponse(status=301, headers={"location": "https://strong.example/"}, url="http://strong.example/"),
    }
    resp = client.post("/api/headers/scan", json={"url": "https://strong.example/"}, headers=AUTH)
    data = resp.json()
    assert resp.status_code == 200
    assert data["grade"] in {"A+", "A", "B"}
    assert data["csp"]["issues"] == []
    assert data["hsts"]["max_age"] == 63072000
    assert data["hsts"]["include_subdomains"] is True
    assert data["http_redirect"]["redirects_to_https"] is True


def test_headers_scan_user_agent(client, fake_http):
    FakeAsyncClient.default = _good_https_response()
    client.post("/api/headers/scan", json={"url": "https://agent.example/"}, headers=AUTH)
    assert FakeAsyncClient.requests, "запрос должен был выполниться"


# ---------------------------------------------------------------------------
# /api/osint/lookup
# ---------------------------------------------------------------------------

def test_osint_detect_types(client):
    from midnight.tools.osint import detect_type
    assert detect_type("8.8.8.8") == "ipv4"
    assert detect_type("2001:4860:4860::8888") == "ipv6"
    assert detect_type("example.com") == "domain"
    assert detect_type("https://example.com/path") == "url"
    assert detect_type("d41d8cd98f00b204e9800998ecf8427e") == "md5"
    assert detect_type("da39a3ee5e6b4b0d3255bfef95601890afd80709") == "sha1"
    assert detect_type("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == "sha256"
    with pytest.raises(ValueError):
        detect_type("!!!not-an-indicator!!!")


def test_osint_hash_lookup(client, fake_http):
    sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    resp = client.post("/api/osint/lookup", json={"indicator": sha}, headers=AUTH)
    assert resp.status_code == 200
    data = resp.json()
    assert data["type"] == "sha256"
    assert data["virustotal"]["configured"] is False
    assert "virustotal" in data["pivot_links"]
    assert "malwarebazaar" in data["pivot_links"]
    assert "virustotal.com/gui/file/" in data["pivot_links"]["virustotal"]


def test_osint_domain_lookup(client, monkeypatch, fake_http):
    records = {
        ("example.com", "A"): ["93.184.216.34"],
        ("example.com", "MX"): ["10 mail.example.com"],
    }
    _patch_dns(monkeypatch, records)
    rdap_body = json.dumps({
        "events": [{"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"}],
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Test Registrar LLC"]]]}],
    }).encode()
    FakeAsyncClient.routes = {
        "rdap.org": FakeResponse(status=200, body=rdap_body, headers={"content-type": "application/rdap+json"}, url="https://rdap.org/domain/example.com"),
    }
    FakeAsyncClient.default = FakeResponse(status=200, headers={}, url="https://example.com/")
    resp = client.post("/api/osint/lookup", json={"indicator": "example.com"}, headers=AUTH)
    data = resp.json()
    assert resp.status_code == 200
    assert data["type"] == "domain"
    assert "93.184.216.34" in data["dns"]["a"]
    assert data["rdap"]["registrar"] == "Test Registrar LLC"
    assert data["rdap"]["age_days"] > 9000
    assert "abuseipdb" not in data["pivot_links"]  # abuseipdb только для IP
    assert "urlhaus" in data["pivot_links"]


def test_osint_url_redirect_chain(client, fake_http):
    FakeAsyncClient.routes = {
        "short.example": FakeResponse(status=301, headers={"location": "https://final.example/landing"}, url="https://short.example/"),
        "final.example": FakeResponse(status=200, headers={}, url="https://final.example/landing"),
    }
    resp = client.post("/api/osint/lookup", json={"indicator": "https://short.example/"}, headers=AUTH)
    data = resp.json()
    assert resp.status_code == 200
    assert data["type"] == "url"
    assert any("final.example" in u for u in data["redirect_chain"])
    assert data["final_url"] == "https://final.example/landing"


def test_osint_ip_lookup(client, monkeypatch, fake_http):
    _patch_dns(monkeypatch, {})
    rdap_body = json.dumps({
        "name": "GOOGLE",
        "handle": "NET-8-8-8-0-1",
        "startAddress": "8.8.8.0",
        "endAddress": "8.8.8.255",
        "entities": [],
        "events": [],
    }).encode()
    FakeAsyncClient.routes = {
        "rdap.org": FakeResponse(status=200, body=rdap_body, url="https://rdap.org/ip/8.8.8.8"),
    }
    resp = client.post("/api/osint/lookup", json={"indicator": "8.8.8.8"}, headers=AUTH)
    data = resp.json()
    assert resp.status_code == 200
    assert data["type"] == "ipv4"
    assert data["rdap"]["network"]["name"] == "GOOGLE"
    assert data["pivot_links"]["abuseipdb"] == "https://www.abuseipdb.com/check/8.8.8.8"
    assert "shodan" in data["pivot_links"]
    assert "greynoise" in data["pivot_links"]


# ---------------------------------------------------------------------------
# /api/ports
# ---------------------------------------------------------------------------

def test_ports_search_443(client):
    resp = client.get("/api/ports?q=443", headers=AUTH)
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] >= 1
    ports = [r["port"] for r in data["results"]]
    assert 443 in ports
    entry = [r for r in data["results"] if r["port"] == 443][0]
    assert entry["name"] == "HTTPS"
    assert entry["risk"]["level"]
    assert entry["hardening"]
    assert "CC BY" in data["license"]


def test_ports_detail_3389(client):
    resp = client.get("/api/ports/3389", headers=AUTH)
    assert resp.status_code == 200
    data = resp.json()
    assert data["port"] == 3389
    assert data["category"] == "remote-access"
    assert data["range"] == "registered"
    assert data["hardening"]
    assert data["summary"]


def test_ports_detail_not_found(client):
    resp = client.get("/api/ports/1", headers=AUTH)
    # порт 1 (tcpmux) может существовать; берём заведомо отсутствующий
    resp = client.get("/api/ports/65534", headers=AUTH)
    if resp.status_code == 200:
        pytest.skip("порт 65534 есть в датасете")
    assert resp.status_code == 404


def test_ports_filter_category(client):
    resp = client.get("/api/ports?category=email&limit=100", headers=AUTH)
    data = resp.json()
    assert data["total"] > 3
    assert all(r["category"] == "email" for r in data["results"])
    ports = {r["port"] for r in data["results"]}
    assert 25 in ports or 587 in ports


def test_ports_filter_risk_and_protocol(client):
    resp = client.get("/api/ports?protocol=tcp&risk=high&limit=100", headers=AUTH)
    data = resp.json()
    for r in data["results"]:
        assert r["risk"]["level"] == "high"
        assert "tcp" in r["protocols"]


def test_ports_range_filter(client):
    resp = client.get("/api/ports?range=well-known&limit=500", headers=AUTH)
    data = resp.json()
    assert all(r["port"] <= 1023 for r in data["results"])
    assert data["total"] > 100


def test_ports_csv_export(client):
    resp = client.get("/api/ports?format=csv&q=443", headers=AUTH)
    assert resp.status_code == 200
    assert "text/csv" in resp.headers["content-type"]
    lines = resp.text.strip().splitlines()
    assert lines[0].startswith("port,end,name")
    assert any(line.startswith("443,") for line in lines[1:])


def test_ports_json_export(client):
    resp = client.get("/api/ports?format=json&category=vpn-tunnels", headers=AUTH)
    data = resp.json()
    assert resp.status_code == 200
    assert data["count"] > 0
    assert all(p["category"] == "vpn-tunnels" for p in data["ports"])


def test_ports_dataset_size(client):
    resp = client.get("/api/ports?limit=1", headers=AUTH)
    data = resp.json()
    assert data["total"] >= 6000, f"ожидалось ~6119 портов, получено {data['total']}"


# ---------------------------------------------------------------------------
# /api/data/*
# ---------------------------------------------------------------------------

def test_lolbas_dataset(client):
    resp = client.get("/api/data/lolbas", headers=AUTH)
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["entries"]) >= 200
    entry = data["entries"][0]
    assert entry["name"]
    assert isinstance(entry["paths"], list)
    assert isinstance(entry["commands"], list)
    assert "attribution" in data


def test_revshells_dataset(client):
    resp = client.get("/api/data/revshells", headers=AUTH)
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["templates"]) >= 60
    assert len(data["listeners"]) >= 9
    types = {t["type"] for t in data["templates"]}
    assert {"reverse", "bind", "msf", "hoax", "extra"} <= types
    platforms = set()
    for t in data["templates"]:
        platforms.update(t["platform"])
    assert {"linux", "windows", "macos", "android"} <= platforms
    listener_ids = {l["id"] for l in data["listeners"]}
    assert {"nc", "ncat", "socat", "pwncat", "rlwrap-nc", "openssl", "msfconsole", "chisel", "ligolo"} <= listener_ids
    for t in data["templates"]:
        assert any(ph in t["payload"] for ph in ("{LHOST}", "{RPORT}", "{LPORT}", "{BASE64_PAYLOAD}")) or "msfvenom" in t["language"] or "shell.csproj" in t["payload"] or "shell.sct" in t["payload"]


# ---------------------------------------------------------------------------
# Заголовки безопасности ответов
# ---------------------------------------------------------------------------

def test_security_headers_on_api(client):
    resp = client.get("/api/ports?limit=1", headers=AUTH)
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["referrer-policy"] == "no-referrer"
    assert "no-store" in resp.headers["cache-control"]


# ---------------------------------------------------------------------------
# Статика SPA
# ---------------------------------------------------------------------------

def test_static_index(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert "Midnight Protocol" in resp.text
    assert "app.js" in resp.text


def test_static_assets(client):
    for path in ("/static/app.js", "/static/styles.css"):
        resp = client.get(path)
        assert resp.status_code == 200, path
        assert len(resp.content) > 1000


def test_static_tools_modules(client):
    for name in ("ioc", "eml", "email-security", "headers", "osint", "ports", "dataforge", "lolbas", "revshell"):
        resp = client.get(f"/static/tools/{name}.js")
        assert resp.status_code == 200, name


def test_osint_domain_without_a_skips_https_and_vt_404(client, monkeypatch, fake_http):
    from midnight.tools import osint as osint_mod
    osint_mod.osint_cache._data.clear()
    monkeypatch.setenv("VT_API_KEY", "test-vt-key")
    _patch_dns(monkeypatch, {
        ("mailonly.example", "MX"): ["10 mx.mailonly.example"],
        ("mailonly.example", "NS"): ["ns1.mailonly.example"],
    })
    FakeAsyncClient.routes = {
        "virustotal.com": FakeResponse(status=404, body=b"{}", url="https://www.virustotal.com/api/v3/domains/mailonly.example"),
        "rdap.org": FakeResponse(status=404, body=b"{}", url="https://rdap.org/domain/mailonly.example"),
    }
    resp = client.post("/api/osint/lookup", json={"indicator": "mailonly.example"}, headers=AUTH)
    assert resp.status_code == 200
    data = resp.json()
    assert any("нет A/AAAA-записей" in w for w in data["warnings"])
    assert not any("mailonly.example/" in req[1] for req in FakeAsyncClient.requests)
    assert data["virustotal"] == {"configured": True, "not_found": True}


def test_osint_vt_timeout_ipv4_fallback_and_no_cache(client, monkeypatch):
    import httpx
    from midnight.tools import osint as osint_mod
    osint_mod.osint_cache._data.clear()
    monkeypatch.setenv("VT_API_KEY", "test-vt-key")

    calls = []

    class TimeoutClient:
        def __init__(self, *args, **kwargs):
            calls.append(kwargs.get("transport"))

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url, **kwargs):
            raise httpx.ConnectTimeout("")

    monkeypatch.setattr(osint_mod.httpx, "AsyncClient", TimeoutClient)
    sha = "a" * 64
    resp = client.post("/api/osint/lookup", json={"indicator": sha}, headers=AUTH)
    assert resp.status_code == 200
    data = resp.json()
    # Первый вызов с дефолтным транспортом, второй — fallback на IPv4 transport
    assert len(calls) == 2
    assert calls[0] is None
    assert calls[1] is not None
    assert "Таймаут" in data["virustotal"]["error"]
    assert osint_mod.osint_cache.get(f"sha256:{sha}") is None
