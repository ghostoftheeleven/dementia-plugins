"""Общая защита: SSRF-фильтрация исходящих запросов, TTL-кэш, лимиты.

Все сетевые операции инструментов обязаны проходить через validate_public_host /
safe_fetch — иначе сервис превращается в открытый прокси для разведки внутренних сетей.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import threading
import time
from typing import Any
from urllib.parse import urlparse, urlsplit, urlunsplit

import dns.resolver
import httpx

MAX_UPLOAD_BYTES = 50 * 1024 * 1024      # 50 МБ на загрузку
MAX_EXTRACTED_BYTES = 150 * 1024 * 1024  # 150 МБ суммарно из архива
MAX_FILES = 1500
MAX_TEXT_SCAN_BYTES = 2 * 1024 * 1024    # 2 МБ на текстовый анализ одного файла
DNS_LOOKUP_TIMEOUT = 5.0                     # общий таймаут async DNS-валидации

USER_AGENT = "MidnightProtocol-HttpProbe/2.0"

# Разрешённые схемы для внешних запросов
_ALLOWED_SCHEMES = {"http", "https"}


class SsrfError(ValueError):
    """Адрес отклонён политикой SSRF-защиты."""


def make_dns_resolver() -> dns.resolver.Resolver:
    """Создаёт resolver с короткими независимыми таймаутами.

    Resolver нельзя безопасно переиспользовать между потоками asyncio.to_thread,
    поэтому каждый DNS-запрос создаёт отдельный экземпляр.
    """
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3.0
    resolver.lifetime = 5.0
    return resolver


def _ip_is_forbidden(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _ip_is_forbidden(ip.ipv4_mapped)
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _normalize_host(host: str) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address | None]:
    host = (host or "").strip().strip("[]")
    if not host:
        raise SsrfError("Пустое имя хоста")
    if host.lower() in {"localhost", "localhost.localdomain"} or host.lower().endswith(".localhost"):
        raise SsrfError("Адрес localhost запрещён политикой безопасности")
    if host.lower().endswith((".local", ".internal", ".lan", ".corp")):
        raise SsrfError("Локальные доменные имена запрещены политикой безопасности")

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and _ip_is_forbidden(ip):
        raise SsrfError(f"Адрес {host} относится к запрещённому диапазону (частная/служебная сеть)")
    return host, ip


def _public_addrs_from_getaddrinfo(host: str, infos: list[Any]) -> list[str]:
    addrs: list[str] = []
    for info in infos:
        raw = info[4][0]
        try:
            resolved = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if _ip_is_forbidden(resolved):
            raise SsrfError(
                f"Домен {host} резолвится в запрещённый адрес {raw} (частная/служебная сеть)"
            )
        if str(resolved) not in addrs:
            addrs.append(str(resolved))

    if not addrs:
        raise SsrfError(f"Не удалось разрешить имя хоста: {host}")
    return addrs


def validate_public_host(host: str) -> list[str]:
    """Резолвит хост и проверяет каждый полученный IP.

    Возвращает список публичных IP-адресов. Выбрасывает SsrfError, если хост
    резолвится хотя бы в один приватный/loopback/link-local/multicast/reserved/
    unspecified адрес (или не резолвится вовсе). Синхронный вариант сохранён
    для совместимости; async-сетевой код использует validate_public_host_async.
    """
    host, ip = _normalize_host(host)
    if ip is not None:
        return [str(ip)]

    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        raise SsrfError(f"Не удалось разрешить имя хоста: {host}")
    return _public_addrs_from_getaddrinfo(host, infos)


async def validate_public_host_async(host: str, timeout: float = DNS_LOOKUP_TIMEOUT) -> list[str]:
    """Async-вариант validate_public_host: blocking getaddrinfo выполняется в потоке."""
    host, ip = _normalize_host(host)
    if ip is not None:
        return [str(ip)]

    try:
        infos = await asyncio.wait_for(
            asyncio.to_thread(socket.getaddrinfo, host, None, proto=socket.IPPROTO_TCP),
            timeout=timeout,
        )
    except TimeoutError:
        raise SsrfError(f"Таймаут разрешения имени хоста: {host}")
    except socket.gaierror:
        raise SsrfError(f"Не удалось разрешить имя хоста: {host}")
    return _public_addrs_from_getaddrinfo(host, infos)


def _validate_url_parts(url: str) -> str:
    """Проверяет схему/порт URL и возвращает hostname для DNS-валидации."""
    parsed = urlparse(url)
    if parsed.scheme not in _ALLOWED_SCHEMES:
        raise SsrfError("Разрешены только схемы http и https")
    if not parsed.hostname:
        raise SsrfError("В URL отсутствует имя хоста")
    try:
        port = parsed.port
    except ValueError:
        raise SsrfError("В URL указан некорректный порт")
    if port is not None and not (1 <= port <= 65535):
        raise SsrfError("В URL указан некорректный порт")
    return parsed.hostname


def validate_url(url: str) -> list[str]:
    """Проверяет схему/порт URL и возвращает проверенные публичные IP хоста."""
    return validate_public_host(_validate_url_parts(url))


async def validate_url_async(url: str, timeout: float = DNS_LOOKUP_TIMEOUT) -> list[str]:
    """Async-вариант validate_url без блокировки event loop на DNS."""
    return await validate_public_host_async(_validate_url_parts(url), timeout=timeout)


def _ascii_host(hostname: str) -> str:
    try:
        return hostname.encode("idna").decode("ascii")
    except UnicodeError:
        raise SsrfError("Некорректное имя хоста в URL")


def _host_header(hostname: str, port: int | None, scheme: str) -> str:
    host = _ascii_host(hostname)
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        return f"{host}:{port}"
    return host


def _pinned_url(url: str, ip: str) -> str:
    """Возвращает URL, где host заменён на уже проверенный IP, без повторного DNS."""
    split = urlsplit(url)
    try:
        port = split.port
    except ValueError:
        raise SsrfError("В URL указан некорректный порт")

    userinfo = ""
    if split.username:
        userinfo = split.username
        if split.password:
            userinfo += f":{split.password}"
        userinfo += "@"
    ip_host = f"[{ip}]" if ":" in ip else ip
    netloc = f"{userinfo}{ip_host}"
    if port is not None:
        netloc += f":{port}"
    # Fragment не передаётся в HTTP-запросе; path/query сохраняются без изменений.
    return urlunsplit((split.scheme, netloc, split.path, split.query, ""))


async def safe_fetch(
    url: str,
    *,
    method: str = "GET",
    timeout: float = 15.0,
    max_redirects: int = 5,
    read_body: bool = True,
    max_body_bytes: int = 2 * 1024 * 1024,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Выполняет HTTP-запрос с проверкой SSRF на КАЖДОМ хопе редиректа.

    DNS-pinning: после проверки всех адресов хоста соединение выполняется
    напрямую по первому проверенному IP. Повторный DNS-lookup в httpx не
    используется, поэтому DNS-rebinding между валидацией и подключением не даёт
    атакующему подменить адрес. TLS SNI и проверка сертификата остаются привязаны
    к исходному hostname через extensions["sni_hostname"].

    Возвращает dict: url (финальный), status, headers, body (bytes или None),
    redirect_chain (список URL), tls (информация о сертификате или None).
    """
    await validate_url_async(url)
    current = url
    chain: list[str] = []
    hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        hdrs.update(headers)

    body: bytes | None = None
    tls_info: dict[str, Any] | None = None

    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        verify=True,
    ) as client:
        for _hop in range(max_redirects + 1):
            # Повторная проверка перед каждым запросом: редирект внутрь сети
            # или DNS-ответ с приватным адресом отклоняются до подключения.
            ips = await validate_url_async(current)
            pinned_ip = ips[0]
            parsed = urlsplit(current)
            hostname = parsed.hostname or ""
            try:
                port = parsed.port
            except ValueError:
                raise SsrfError("В URL указан некорректный порт")

            request_headers = dict(hdrs)
            request_headers["Host"] = _host_header(hostname, port, parsed.scheme)
            pinned = _pinned_url(current, pinned_ip)

            extensions: dict[str, Any] = {}
            try:
                ipaddress.ip_address(hostname.strip("[]"))
                host_is_ip = True
            except ValueError:
                host_is_ip = False
            if parsed.scheme == "https" and not host_is_ip:
                # В httpcore 1.x sni_hostname — str; он используется и для SNI,
                # и для проверки имени в сертификате, несмотря на IP в URL.
                extensions["sni_hostname"] = _ascii_host(hostname)

            async with client.stream(
                method,
                pinned,
                headers=request_headers,
                extensions=extensions or None,
            ) as response:
                if response.is_redirect or response.is_permanent_redirect:
                    location = response.headers.get("location", "")
                    if not location:
                        break
                    nxt = httpx.URL(current).join(location)
                    nxt_str = str(nxt)
                    chain.append(nxt_str)
                    await validate_url_async(nxt_str)  # SSRF-проверка следующего хопа до перехода
                    current = nxt_str
                    continue

                if read_body:
                    limited = bytearray()
                    async for chunk in response.aiter_bytes():
                        remaining = max_body_bytes - len(limited)
                        if remaining <= 0:
                            break
                        if len(chunk) > remaining:
                            limited.extend(chunk[:remaining])
                            break
                        limited.extend(chunk)
                        if len(limited) >= max_body_bytes:
                            break
                    body = bytes(limited)

                tls_info = _extract_tls_info(response)
                return {
                    "url": current,
                    "status": response.status_code,
                    "headers": response.headers,
                    "body": body,
                    "redirect_chain": chain,
                    "tls": tls_info,
                    "response": response,
                }

    raise SsrfError(f"Превышено число редиректов ({max_redirects})")


def _extract_tls_info(response: httpx.Response) -> dict[str, Any] | None:
    """Извлекает сведения о TLS-сертификате из транспорта httpx, если доступны."""
    try:
        stream = response.extensions.get("network_stream")
        if stream is None:
            return None
        ssl_object = stream.get_extra_info("ssl_object")
        if ssl_object is None:
            return None
        return parse_cert_dict(ssl_object.getpeercert())
    except Exception:
        return None


def parse_cert_dict(cert: dict[str, Any] | None) -> dict[str, Any] | None:
    """Нормализует dict сертификата в формате ssl.getpeercert()."""
    if not cert:
        return None

    def _flatten(rdn_seq: Any) -> str:
        parts = []
        for rdn in rdn_seq or []:
            for key, value in rdn:
                parts.append(f"{key}={value}")
        return ", ".join(parts)

    not_after = cert.get("notAfter")
    not_before = cert.get("notBefore")
    days_left = None
    if not_after:
        try:
            import datetime as _dt

            expires = _dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days_left = (expires - _dt.datetime.utcnow()).days
        except Exception:
            days_left = None

    san = [value for kind, value in cert.get("subjectAltName", []) if kind.lower() == "dns"]
    return {
        "subject": _flatten(cert.get("subject")),
        "issuer": _flatten(cert.get("issuer")),
        "san": san,
        "not_before": not_before,
        "not_after": not_after,
        "days_until_expiry": days_left,
    }


class TTLCache:
    """Простой потокобезопасный TTL-кэш в памяти с ограничением числа записей."""

    def __init__(self, ttl_seconds: float, max_entries: int = 512) -> None:
        self.ttl = ttl_seconds
        self.max_entries = max_entries
        self._data: dict[str, tuple[float, Any]] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> Any | None:
        with self._lock:
            item = self._data.get(key)
            if item is None:
                return None
            expires, value = item
            if expires < time.monotonic():
                self._data.pop(key, None)
                return None
            return value

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            if len(self._data) >= self.max_entries:
                # вытесняем самые старые записи (четверть кэша)
                ordered = sorted(self._data.items(), key=lambda kv: kv[1][0])
                for old_key, _ in ordered[: max(1, self.max_entries // 4)]:
                    self._data.pop(old_key, None)
            self._data[key] = (time.monotonic() + self.ttl, value)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()


# Кэши инструментов: 5 минут для headers/email-security, 30 минут для OSINT
headers_cache = TTLCache(ttl_seconds=5 * 60)
emailsec_cache = TTLCache(ttl_seconds=5 * 60)
osint_cache = TTLCache(ttl_seconds=30 * 60)
