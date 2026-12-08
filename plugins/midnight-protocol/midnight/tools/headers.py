"""Сканер HTTP-заголовков безопасности.

Запросы — только через safe_fetch (SSRF-проверка каждого хопа редиректа),
тело ответа не читается, User-Agent фиксированный: MidnightProtocol-HttpProbe/2.0.
"""
from __future__ import annotations

import time
from typing import Any

from ..security import safe_fetch, headers_cache, USER_AGENT, SsrfError

SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]


def _finding(status: str, key: str, title: str, detail: str, fix: str = "") -> dict[str, Any]:
    return {"status": status, "key": key, "title": title, "detail": detail, "fix": fix}


def _grade(findings: list[dict[str, Any]]) -> str:
    fails = sum(1 for f in findings if f["status"] == "fail")
    warns = sum(1 for f in findings if f["status"] == "warn")
    if fails == 0 and warns == 0:
        return "A+"
    if fails == 0 and warns <= 1:
        return "A"
    if fails == 0:
        return "B"
    if fails == 1 and warns <= 2:
        return "C"
    if fails <= 2:
        return "D"
    return "F"


def _analyze_csp(value: str | None, findings: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not value:
        findings.append(_finding("fail", "csp_missing", "Content-Security-Policy отсутствует",
                                 "Без CSP браузер не ограничивает источники скриптов — XSS-атаки выполняются без препятствий.",
                                 "Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"))
        return None
    lower = value.lower()
    issues = []
    if "'unsafe-inline'" in lower:
        issues.append("unsafe-inline")
        findings.append(_finding("warn", "csp_unsafe_inline", "CSP разрешает 'unsafe-inline'",
                                 "Инлайн-скрипты и стили выполняются без ограничений — большинство XSS-пейлоадов сработает.",
                                 "Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none' — уберите 'unsafe-inline', используйте nonce или хэши."))
    if "'unsafe-eval'" in lower:
        issues.append("unsafe-eval")
        findings.append(_finding("warn", "csp_unsafe_eval", "CSP разрешает 'unsafe-eval'",
                                 "eval() и строковые конструкторы кода доступны — упрощает эксплуатацию XSS.",
                                 "Content-Security-Policy без 'unsafe-eval' — перепишите код без eval()."))
    if re_wildcard(value):
        issues.append("wildcard")
        findings.append(_finding("warn", "csp_wildcard", "CSP содержит wildcard-источник «*»",
                                 "Любой внешний источник разрешён — защита CSP практически нулевая.",
                                 "Content-Security-Policy: default-src 'self' — замените «*» на конкретные доверенные домены."))
    if "frame-ancestors" not in lower:
        issues.append("no-frame-ancestors")
        findings.append(_finding("warn", "csp_no_frame_ancestors", "CSP не ограничивает frame-ancestors",
                                 "Страницу можно встроить в iframe на чужом сайте — риск кликджекинга.",
                                 "Content-Security-Policy: … ; frame-ancestors 'none' (или 'self')."))
    if not issues:
        findings.append(_finding("pass", "csp", "Content-Security-Policy настроен корректно",
                                 "Инлайн-код запрещён, wildcard не используется, frame-ancestors задан."))
    return {"value": value[:1000], "issues": issues}


def re_wildcard(csp: str) -> bool:
    import re
    return bool(re.search(r"(?:^|[;\s])\*(?:\s|;|$)|src[^;]*\s\*(?:\s|;|$)", csp))


def _analyze_hsts(value: str | None, findings: list[dict[str, Any]], is_https: bool) -> dict[str, Any] | None:
    if not is_https:
        return None
    if not value:
        findings.append(_finding("fail", "hsts_missing", "Strict-Transport-Security отсутствует",
                                 "Браузер может открыть сайт по незашифрованному HTTP — возможны даунгрейд-атаки и перехват cookies.",
                                 "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload"))
        return None
    lower = value.lower()
    max_age = None
    for part in value.split(";"):
        part = part.strip()
        if part.lower().startswith("max-age"):
            try:
                max_age = int(part.split("=", 1)[1].strip())
            except (ValueError, IndexError):
                max_age = None
    issues = []
    if max_age is None:
        findings.append(_finding("warn", "hsts_invalid", "HSTS без корректного max-age", "Значение max-age не распознано."))
    elif max_age < 31536000:
        issues.append("short-max-age")
        findings.append(_finding("warn", "hsts_short", f"HSTS max-age слишком короткий ({max_age} с)",
                                 "Рекомендуется не менее 1 года (31536000), лучше 2 года.",
                                 "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload"))
    if "includesubdomains" not in lower:
        issues.append("no-subdomains")
        findings.append(_finding("warn", "hsts_no_subdomains", "HSTS не распространяется на поддомены",
                                 "Поддомены остаются уязвимыми для даунгрейд-атак.",
                                 "Добавьте includeSubDomains в Strict-Transport-Security."))
    if "preload" not in lower:
        issues.append("no-preload")
    if not any(f["key"].startswith("hsts_") and f["status"] == "warn" for f in findings) and max_age and max_age >= 31536000 and "includesubdomains" in lower:
        findings.append(_finding("pass", "hsts", "Strict-Transport-Security настроен корректно",
                                 f"max-age={max_age}, includeSubDomains" + (", preload" if "preload" in lower else "")))
    return {
        "value": value[:300],
        "max_age": max_age,
        "include_subdomains": "includesubdomains" in lower,
        "preload": "preload" in lower,
        "issues": issues,
    }


def _analyze_simple_headers(hdrs: dict[str, str], findings: list[dict[str, Any]]) -> None:
    xfo = hdrs.get("x-frame-options")
    if xfo is None:
        # frame-ancestors из CSP уже может покрывать; здесь отдельное замечание
        findings.append(_finding("warn", "xfo_missing", "X-Frame-Options отсутствует",
                                 "Старые браузеры без поддержки CSP frame-ancestors уязвимы к кликджекингу.",
                                 "X-Frame-Options: DENY (или SAMEORIGIN, если нужен iframe внутри своего сайта)"))
    elif xfo.upper() not in {"DENY", "SAMEORIGIN"}:
        findings.append(_finding("warn", "xfo_invalid", "X-Frame-Options имеет некорректное значение",
                                 f"Значение «{xfo[:80]}» не является DENY или SAMEORIGIN.",
                                 "X-Frame-Options: DENY"))
    else:
        findings.append(_finding("pass", "xfo", "X-Frame-Options настроен", f"Значение: {xfo.upper()}."))

    xcto = hdrs.get("x-content-type-options")
    if xcto is None or xcto.lower() != "nosniff":
        findings.append(_finding("fail", "xcto_missing", "X-Content-Type-Options: nosniff отсутствует",
                                 "Браузер может интерпретировать файлы не по их MIME-типу — вектор для MIME-sniffing атак.",
                                 "X-Content-Type-Options: nosniff"))
    else:
        findings.append(_finding("pass", "xcto", "X-Content-Type-Options настроен", "Значение: nosniff."))

    rp = hdrs.get("referrer-policy")
    good_rp = {"no-referrer", "strict-origin", "strict-origin-when-cross-origin", "same-origin"}
    if rp is None:
        findings.append(_finding("warn", "rp_missing", "Referrer-Policy отсутствует",
                                 "URL страниц (возможно, с токенами и id) утекает в Referer на внешние сайты.",
                                 "Referrer-Policy: strict-origin-when-cross-origin"))
    elif rp.lower() not in good_rp:
        findings.append(_finding("warn", "rp_weak", f"Referrer-Policy слишком слабый ({rp[:60]})",
                                 "Полный URL передаётся сторонним ресурсам.",
                                 "Referrer-Policy: strict-origin-when-cross-origin"))
    else:
        findings.append(_finding("pass", "rp", "Referrer-Policy настроен", f"Значение: {rp}."))

    pp = hdrs.get("permissions-policy")
    if pp is None:
        findings.append(_finding("warn", "pp_missing", "Permissions-Policy отсутствует",
                                 "Камера, микрофон, геолокация и прочие API не ограничены — доступны любому встроенному контенту.",
                                 "Permissions-Policy: camera=(), microphone=(), geolocation=()"))
    else:
        findings.append(_finding("pass", "pp", "Permissions-Policy настроен", f"Значение: {pp[:120]}."))

    xxp = hdrs.get("x-xss-protection")
    if xxp is not None and xxp.strip() not in {"0"}:
        findings.append(_finding("warn", "xxp_legacy", "Устаревший заголовок X-XSS-Protection",
                                 "Заголовок давно удалён из стандартов и создавал уязвимости — рекомендуется убрать его или выставить в 0.",
                                 "Удалите заголовок X-XSS-Protection или задайте значение 0."))


def _analyze_cookies(set_cookies: list[str], findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    analyzed = []
    problems = []
    for cookie in set_cookies[:20]:
        parts = [p.strip() for p in cookie.split(";")]
        name = parts[0].split("=", 1)[0] if parts else "?"
        attrs = {p.lower() for p in parts[1:] if "=" not in p}
        kv = {}
        for p in parts[1:]:
            if "=" in p:
                k, v = p.split("=", 1)
                kv[k.strip().lower()] = v.strip()
        entry = {
            "name": name,
            "secure": "secure" in attrs,
            "httponly": "httponly" in attrs,
            "samesite": kv.get("samesite"),
            "host_prefix": name.startswith("__Host-"),
        }
        analyzed.append(entry)
        problems.append(entry)
    if analyzed:
        insecure = [c["name"] for c in analyzed if not c["secure"]]
        no_httponly = [c["name"] for c in analyzed if not c["httponly"]]
        no_samesite = [c["name"] for c in analyzed if not c["samesite"]]
        host_bad = [c["name"] for c in analyzed if c["host_prefix"] and (not c["secure"] or c.get("samesite") is None)]
        msgs = []
        if insecure:
            msgs.append(f"без Secure: {', '.join(insecure[:5])}")
        if no_httponly:
            msgs.append(f"без HttpOnly: {', '.join(no_httponly[:5])}")
        if no_samesite:
            msgs.append(f"без SameSite: {', '.join(no_samesite[:5])}")
        if msgs:
            findings.append(_finding("warn", "cookies_flags", "Cookies выставляются без защитных флагов",
                                     "; ".join(msgs) + ".",
                                     "Set-Cookie: …; Secure; HttpOnly; SameSite=Lax (Strict для сессий)"))
        else:
            findings.append(_finding("pass", "cookies", "Cookies защищены флагами",
                                     "Secure, HttpOnly и SameSite выставлены корректно."))
    return analyzed


def _analyze_version_leaks(hdrs: dict[str, str], findings: list[dict[str, Any]]) -> dict[str, Any]:
    leaks: dict[str, str] = {}
    for key in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-drupal-cache", "x-backend-server"):
        if hdrs.get(key):
            leaks[key] = hdrs[key][:200]
    if leaks:
        findings.append(_finding("warn", "version_leak", "Сервер раскрывает версии ПО в заголовках",
                                 "; ".join(f"{k}: {v}" for k, v in list(leaks.items())[:4]) + " — облегчает подбор эксплоитов.",
                                 "Скрывайте версии: server_tokens off (nginx), ServerTokens Prod (Apache), уберите X-Powered-By."))
    return leaks


async def scan_headers(url: str) -> dict[str, Any]:
    started = time.monotonic()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    cached = headers_cache.get(url)
    if cached is not None:
        return cached

    findings: list[dict[str, Any]] = []

    # Проверка редиректа http -> https
    http_redirect = None
    if url.startswith("https://"):
        http_variant = "http://" + url[len("https://"):]
        try:
            probe = await safe_fetch(http_variant, method="HEAD", timeout=10, read_body=False)
            chain = [http_variant] + probe["redirect_chain"]
            final = probe["url"]
            http_redirect = {
                "redirects_to_https": final.startswith("https://"),
                "chain": chain + [final],
            }
            if final.startswith("https://"):
                findings.append(_finding("pass", "http_redirect", "HTTP перенаправляет на HTTPS",
                                         "Незашифрованная версия сайта корректно редиректит на защищённую."))
            else:
                findings.append(_finding("fail", "http_redirect", "HTTP не перенаправляет на HTTPS",
                                         f"HTTP-версия доступна напрямую ({final}) — трафик можно перехватить.",
                                         "Настройте постоянный редирект 301 с http:// на https://."))
        except Exception as err:
            http_redirect = {"error": str(err)}

    try:
        resp = await safe_fetch(url, method="GET", timeout=15, read_body=False)
    except SsrfError:
        raise
    except Exception as err:
        raise ValueError(f"Не удалось подключиться к {url}: {err}")

    raw_headers = resp["headers"]
    hdrs = {k.lower(): v for k, v in raw_headers.items()}
    final_url = resp["url"]
    is_https = final_url.startswith("https://")

    csp = _analyze_csp(hdrs.get("content-security-policy"), findings)
    hsts = _analyze_hsts(hdrs.get("strict-transport-security"), findings, is_https)
    _analyze_simple_headers(hdrs, findings)

    set_cookies = raw_headers.get_list("set-cookie") if hasattr(raw_headers, "get_list") else []
    cookies = _analyze_cookies(set_cookies, findings)
    version_leaks = _analyze_version_leaks(hdrs, findings)

    tls = resp.get("tls")
    if tls and tls.get("days_until_expiry") is not None:
        days = tls["days_until_expiry"]
        if days < 0:
            findings.append(_finding("fail", "tls_expired", "TLS-сертификат просрочен",
                                     "Срок действия сертификата истёк — соединение не защищено.",
                                     "Немедленно перевыпустите сертификат."))
        elif days < 14:
            findings.append(_finding("warn", "tls_expiring", f"TLS-сертификат истекает через {days} дн.",
                                     "Скоро потребуется продление, иначе сайт станет недоступен по HTTPS.",
                                     "Настройте автоматическое продление (certbot / acme)."))

    result = {
        "url": url,
        "final_url": final_url,
        "status": resp["status"],
        "redirect_chain": resp["redirect_chain"],
        "http_redirect": http_redirect,
        "grade": _grade(findings),
        "headers": {k: v for k, v in hdrs.items() if k in SECURITY_HEADERS or k in {"server", "x-powered-by", "x-aspnet-version", "x-xss-protection"}},
        "csp": csp,
        "hsts": hsts,
        "cookies": cookies,
        "version_leaks": version_leaks,
        "tls": tls,
        "findings": findings,
        "user_agent": USER_AGENT,
        "duration_ms": round((time.monotonic() - started) * 1000, 1),
    }
    headers_cache.set(url, result)
    return result
