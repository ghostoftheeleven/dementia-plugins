"""OSINT Lookup: автоопределение типа индикатора, DNS, RDAP, TLS,
цепочки редиректов, опциональный VirusTotal и pivot-ссылки.

Приватные/зарезервированные адреса никогда не отправляются наружу.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import ipaddress
import os
import re
import time
from pathlib import Path
from typing import Any

import dns.resolver
import dns.exception
import dns.reversename
import httpx

from ..security import osint_cache, safe_fetch, make_dns_resolver, validate_public_host, SsrfError

_HASH_MD5 = re.compile(r"^[a-fA-F0-9]{32}$")
_HASH_SHA1 = re.compile(r"^[a-fA-F0-9]{40}$")
_HASH_SHA256 = re.compile(r"^[a-fA-F0-9]{64}$")
_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


def detect_type(indicator: str) -> str:
    value = indicator.strip()
    if _HASH_SHA256.match(value):
        return "sha256"
    if _HASH_SHA1.match(value):
        return "sha1"
    if _HASH_MD5.match(value):
        return "md5"
    try:
        ip = ipaddress.ip_address(value.strip("[]"))
        return "ipv6" if ip.version == 6 else "ipv4"
    except ValueError:
        pass
    if value.startswith(("http://", "https://")):
        return "url"
    if _DOMAIN_RE.match(value.rstrip(".")):
        return "domain"
    raise ValueError("Не удалось определить тип индикатора: ожидается IP, домен, URL или хэш файла (MD5/SHA-1/SHA-256)")


def _resolve_sync(name: Any, rtype: str):
    """Синхронный DNS-запрос с короткими таймаутами (вызывать только в потоке)."""
    return make_dns_resolver().resolve(name, rtype)


def _dns_values_sync(domain: str, rtype: str) -> list[str]:
    try:
        answers = _resolve_sync(domain, rtype)
        values = []
        for rdata in answers:
            if rtype == "MX":
                values.append(str(rdata.exchange).rstrip("."))
            elif rtype == "TXT":
                try:
                    values.append(b"".join(rdata.strings).decode("utf-8", errors="replace")[:300])
                except AttributeError:
                    values.append(str(rdata)[:300])
            else:
                values.append(str(rdata).rstrip("."))
        return sorted(set(values))[:20]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout, dns.resolver.NoNameservers, dns.resolver.NoMetaqueries):
        return []


async def _dns_records(domain: str) -> dict[str, Any]:
    """DNS-набор домена без блокировки event loop; типы опрашиваются параллельно."""
    rtypes = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA")

    async def one(rtype: str) -> tuple[str, list[str]]:
        try:
            return rtype.lower(), await asyncio.to_thread(_dns_values_sync, domain, rtype)
        except asyncio.CancelledError:
            raise
        except Exception:
            return rtype.lower(), []

    out: dict[str, Any] = {}
    for key, values in await asyncio.gather(*(one(rtype) for rtype in rtypes)):
        if values:
            out[key] = values
    return out


def _ptr_record_sync(ip: str) -> str | None:
    try:
        rev = dns.reversename.from_address(ip)
        answers = _resolve_sync(rev, "PTR")
        return str(answers[0]).rstrip(".")
    except Exception:
        return None


async def _ptr_record(ip: str) -> str | None:
    return await asyncio.to_thread(_ptr_record_sync, ip)


async def _rdap_lookup(kind: str, value: str) -> dict[str, Any] | None:
    """RDAP-запрос через rdap.org (bootstrap)."""
    url = f"https://rdap.org/{kind}/{value}"
    try:
        resp = await safe_fetch(url, timeout=12)
        if resp["status"] != 200 or not resp.get("body"):
            return None
        import json
        data = json.loads(resp["body"].decode("utf-8", errors="replace"))
    except Exception:
        return None

    result: dict[str, Any] = {}
    events = data.get("events") or []
    for event in events:
        action = event.get("eventAction")
        if action == "registration":
            result["created"] = event.get("eventDate")
        elif action == "expiration":
            result["expires"] = event.get("eventDate")
        elif action == "last changed":
            result["updated"] = event.get("eventDate")

    registrar = None
    for entity in data.get("entities") or []:
        roles = entity.get("roles") or []
        if "registrar" in roles:
            vcard = entity.get("vcardArray")
            if vcard and len(vcard) > 1:
                for item in vcard[1]:
                    if item and item[0] == "fn":
                        registrar = item[3]
                        break
            if registrar is None:
                registrar = entity.get("handle")
    result["registrar"] = registrar

    if kind == "ip":
        result["network"] = {
            "name": data.get("name"),
            "handle": data.get("handle"),
            "start": data.get("startAddress"),
            "end": data.get("endAddress"),
            "cidr": (data.get("cidr0_cidrs") or [{}])[0] if data.get("cidr0_cidrs") else None,
            "country": data.get("country"),
        }
    if result.get("created"):
        try:
            created_dt = dt.datetime.fromisoformat(result["created"].replace("Z", "+00:00"))
            result["age_days"] = (dt.datetime.now(dt.timezone.utc) - created_dt).days
        except Exception:
            pass
    result["raw_url"] = url
    return result


def _pivot_links(kind: str, value: str) -> dict[str, str]:
    links: dict[str, str] = {}
    if kind in {"ipv4", "ipv6"}:
        links["virustotal"] = f"https://www.virustotal.com/gui/ip-address/{value}"
        links["abuseipdb"] = f"https://www.abuseipdb.com/check/{value}"
        links["shodan"] = f"https://www.shodan.io/host/{value}"
        links["censys"] = f"https://search.censys.io/hosts/{value}"
        links["greynoise"] = f"https://viz.greynoise.io/ip/{value}"
        links["otx"] = f"https://otx.alienvault.com/indicator/ip/{value}"
        links["whois"] = f"https://who.is/whois-ip/ip-address/{value}"
    elif kind == "domain":
        links["virustotal"] = f"https://www.virustotal.com/gui/domain/{value}"
        links["shodan"] = f"https://www.shodan.io/search?query=hostname%3A{value}"
        links["censys"] = f"https://search.censys.io/search?resource=hosts&q={value}"
        links["otx"] = f"https://otx.alienvault.com/indicator/domain/{value}"
        links["urlhaus"] = f"https://urlhaus.abuse.ch/browse.php?search={value}"
        links["phishtank"] = f"https://www.phishtank.com/domain/{value}"
        links["whois"] = f"https://who.is/whois/{value}"
    elif kind == "url":
        links["virustotal"] = f"https://www.virustotal.com/gui/url/{_vt_url_id(value)}"
        links["urlhaus"] = f"https://urlhaus.abuse.ch/browse.php?search={value}"
        links["phishtank"] = "https://www.phishtank.com/"
        links["hybrid_analysis"] = "https://www.hybrid-analysis.com/search?query=" + value
    elif kind in {"md5", "sha1", "sha256"}:
        links["virustotal"] = f"https://www.virustotal.com/gui/file/{value}"
        links["malwarebazaar"] = f"https://bazaar.abuse.ch/sample/{value}/" if kind == "sha256" else "https://bazaar.abuse.ch/browse.php?search=" + value
        links["hybrid_analysis"] = f"https://www.hybrid-analysis.com/search?query={value}"
        links["otx"] = f"https://otx.alienvault.com/indicator/file/{value}"
    return links


def _vt_url_id(url: str) -> str:
    import base64
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _vt_api_key() -> str:
    """Читает ключ VirusTotal предпочтительно из защищённого secret-файла."""
    file_path = os.environ.get("VT_API_KEY_FILE", "").strip()
    if file_path:
        try:
            value = Path(file_path).read_text(encoding="utf-8").strip()
            if value:
                return value
        except OSError:
            pass
    return os.environ.get("VT_API_KEY", "").strip()


async def _vt_request(endpoint: str, headers: dict[str, str]) -> httpx.Response:
    """Запрос к VirusTotal с автоматическим откатом на IPv4 при таймауте/сбое подключения (частая проблема IPv6 на VPS)."""
    timeout = httpx.Timeout(connect=5.0, read=10.0, write=5.0, pool=5.0)
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            return await client.get(endpoint, headers=headers)
    except (httpx.ConnectTimeout, httpx.ConnectError):
        ipv4_transport = httpx.AsyncHTTPTransport(local_address="0.0.0.0")
        ipv4_timeout = httpx.Timeout(connect=6.0, read=10.0, write=5.0, pool=5.0)
        async with httpx.AsyncClient(timeout=ipv4_timeout, transport=ipv4_transport) as client:
            return await client.get(endpoint, headers=headers)


async def _vt_lookup(kind: str, value: str) -> dict[str, Any]:
    """VirusTotal API v3, если задан VT_API_KEY или VT_API_KEY_FILE."""
    api_key = _vt_api_key()
    if not api_key:
        return {"configured": False}
    endpoint_map = {
        "ipv4": f"https://www.virustotal.com/api/v3/ip_addresses/{value}",
        "ipv6": f"https://www.virustotal.com/api/v3/ip_addresses/{value}",
        "domain": f"https://www.virustotal.com/api/v3/domains/{value}",
        "url": f"https://www.virustotal.com/api/v3/urls/{_vt_url_id(value)}",
        "md5": f"https://www.virustotal.com/api/v3/files/{value}",
        "sha1": f"https://www.virustotal.com/api/v3/files/{value}",
        "sha256": f"https://www.virustotal.com/api/v3/files/{value}",
    }
    endpoint = endpoint_map.get(kind)
    if endpoint is None:
        return {"configured": True, "error": "Тип индикатора не поддерживается VirusTotal"}
    headers = {"x-apikey": api_key, "User-Agent": "MidnightProtocol/2.0"}
    try:
        resp = await _vt_request(endpoint, headers)
        if resp.status_code == 404:
            return {"configured": True, "not_found": True}
        if resp.status_code in {401, 403}:
            return {"configured": True, "error": f"Неверный API-ключ или нет доступа (HTTP {resp.status_code})"}
        if resp.status_code == 429:
            return {"configured": True, "error": "Превышен лимит запросов API (HTTP 429)", "transient_error": True}
        if resp.status_code >= 500:
            return {"configured": True, "error": f"Сервер VirusTotal вернул HTTP {resp.status_code}", "transient_error": True}
        if resp.status_code != 200:
            return {"configured": True, "error": f"HTTP {resp.status_code}"}
        data = resp.json().get("data", {})
        attrs = data.get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "configured": True,
            "malicious": stats.get("malicious"),
            "suspicious": stats.get("suspicious"),
            "harmless": stats.get("harmless"),
            "undetected": stats.get("undetected"),
            "reputation": attrs.get("reputation"),
            "link": f"https://www.virustotal.com/gui/{'ip-address' if kind in {'ipv4','ipv6'} else 'domain' if kind == 'domain' else 'url' if kind == 'url' else 'file'}/{value}",
        }
    except httpx.TimeoutException:
        return {
            "configured": True,
            "error": "Таймаут подключения к virustotal.com (проверьте доступность с ноды)",
            "transient_error": True,
        }
    except httpx.RequestError as err:
        detail = str(err).strip() or type(err).__name__
        return {"configured": True, "error": f"Сетевая ошибка: {detail}", "transient_error": True}
    except Exception as err:
        detail = str(err).strip() or type(err).__name__
        return {"configured": True, "error": f"Ошибка запроса: {detail}", "transient_error": True}


async def lookup(indicator: str) -> dict[str, Any]:
    started = time.monotonic()
    value = indicator.strip()
    kind = detect_type(value)

    cache_key = f"{kind}:{value.lower()}"
    cached = osint_cache.get(cache_key)
    if cached is not None:
        return cached

    result: dict[str, Any] = {
        "indicator": value,
        "type": kind,
        "dns": {},
        "rdap": None,
        "tls": None,
        "redirect_chain": [],
        "virustotal": None,
        "pivot_links": _pivot_links(kind, value),
        "warnings": [],
    }

    if kind in {"ipv4", "ipv6"}:
        ip_str = value.strip("[]")
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified or (ip.version == 6 and ip.ipv4_mapped is not None and ip.ipv4_mapped.is_private):
            raise SsrfError(f"Адрес {ip_str} относится к частной/служебной сети — внешняя проверка не выполняется")
        ptr = await _ptr_record(ip_str)
        if ptr:
            result["dns"]["ptr"] = ptr
        result["rdap"] = await _rdap_lookup("ip", ip_str)
        result["virustotal"] = await _vt_lookup(kind, ip_str)

    elif kind == "domain":
        domain = value.rstrip(".").lower()
        result["dns"] = await _dns_records(domain)
        result["rdap"] = await _rdap_lookup("domain", domain)
        # TLS и редиректы — мягко (если DNS подтвердил отсутствие A/AAAA, не делаем лишний запрос)
        if result["dns"] and not result["dns"].get("a") and not result["dns"].get("aaaa"):
            result["warnings"].append("У домена нет A/AAAA-записей — проверка HTTPS и редиректов пропущена.")
        else:
            try:
                resp = await safe_fetch(f"https://{domain}/", method="GET", timeout=10, read_body=False)
                result["redirect_chain"] = resp["redirect_chain"] + ([resp["url"]] if resp["redirect_chain"] else [])
                result["tls"] = resp.get("tls")
                result["http_status"] = resp["status"]
            except Exception as err:
                result["warnings"].append(f"Не удалось проверить HTTPS: {err}")
        result["virustotal"] = await _vt_lookup(kind, domain)

    elif kind == "url":
        # safe_fetch сам проверит SSRF; приватные хосты отклоняются
        resp = await safe_fetch(value, method="GET", timeout=15, read_body=False)
        result["redirect_chain"] = resp["redirect_chain"] + ([resp["url"]] if resp["url"] != value or resp["redirect_chain"] else [])
        result["final_url"] = resp["url"]
        result["http_status"] = resp["status"]
        result["tls"] = resp.get("tls")
        from urllib.parse import urlparse
        host = urlparse(resp["url"]).hostname
        if host and not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
            result["dns"] = await _dns_records(host)
        result["virustotal"] = await _vt_lookup(kind, value)

    else:  # хэши — только VT и pivot-ссылки
        result["virustotal"] = await _vt_lookup(kind, value.lower())
        result["warnings"].append("Для хэшей выполняется только проверка по базам (VirusTotal при наличии ключа) и pivot-ссылки.")

    result["duration_ms"] = round((time.monotonic() - started) * 1000, 1)
    vt_result = result.get("virustotal")
    if not (isinstance(vt_result, dict) and vt_result.get("transient_error")):
        osint_cache.set(cache_key, result)
    return result
