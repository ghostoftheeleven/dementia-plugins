"""Аудит почтовой безопасности домена: SPF, DKIM, DMARC, MTA-STS, TLS-RPT, BIMI.

Реальные DNS-запросы выполняются через dnspython; HTTP — только через safe_fetch
(SSRF-защита). В тестах DNS подменяется моками.
"""
from __future__ import annotations

import asyncio
import base64
import re
import time
from typing import Any
from urllib.parse import urlparse

import dns.resolver
import dns.exception

from ..security import safe_fetch, emailsec_cache, make_dns_resolver, SsrfError

DEFAULT_DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2",
    "dkim", "mail", "smtp", "email", "mx", "mta", "mandrill", "sendgrid",
    "amazonses", "protonmail", "mailgun", "postmark", "zoho", "yandex",
    "mailru", "sparkpost", "mailchimp", "cm", "hs1", "hs2", "turbo-smtp",
    "sendinblue", "brevo", "zendesk1", "zendesk2", "freshdesk", "hubspot",
    "smtpapi", "everlytickey1", "everlytickey2",
]

MAX_DNS_LOOKUPS = 10  # лимит RFC 7208 для SPF


def extract_domain(raw: str) -> str:
    """Извлекает домен из email, URL или чистого доменного имени."""
    value = (raw or "").strip().lower()
    if not value:
        raise ValueError("Не указан домен для анализа")
    if "@" in value and "://" not in value:
        value = value.rsplit("@", 1)[1]
    if "://" in value:
        host = urlparse(value).hostname or ""
        value = host
    value = value.strip().strip(".")
    value = re.sub(r"^www\.", "", value)
    if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value):
        raise ValueError(f"Некорректное имя домена: {raw}")
    return value


def _resolve_sync(name: str, rtype: str):
    """Синхронный DNS-запрос с короткими таймаутами (вызывать только в потоке)."""
    return make_dns_resolver().resolve(name, rtype)


def _txt_records_sync(name: str) -> list[str]:
    """Возвращает TXT-записи (склеенные строки). Ошибки — пустой список."""
    try:
        answers = _resolve_sync(name, "TXT")
        out = []
        for rdata in answers:
            try:
                strings = rdata.strings  # type: ignore[attr-defined]
                out.append(b"".join(strings).decode("utf-8", errors="replace"))
            except AttributeError:
                out.append(str(rdata).strip('"'))
        return out
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout, dns.resolver.NoNameservers):
        return []


async def _txt_records(name: str) -> list[str]:
    """TXT-записи без блокировки event loop uvicorn."""
    return await asyncio.to_thread(_txt_records_sync, name)


def _query_sync(name: str, rtype: str) -> list[str]:
    try:
        answers = _resolve_sync(name, rtype)
        return [str(rdata).rstrip(".") if rtype in {"MX", "NS", "CNAME", "PTR"} else str(rdata) for rdata in answers]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout, dns.resolver.NoNameservers):
        return []


async def _query(name: str, rtype: str) -> list[str]:
    return await asyncio.to_thread(_query_sync, name, rtype)


def _mx_records_sync(domain: str) -> list[dict[str, Any]]:
    try:
        answers = _resolve_sync(domain, "MX")
        return sorted(
            ({"host": str(r.exchange).rstrip("."), "priority": int(r.preference)} for r in answers),
            key=lambda x: x["priority"],
        )
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.exception.Timeout, dns.resolver.NoNameservers):
        return []


async def _mx_records(domain: str) -> list[dict[str, Any]]:
    return await asyncio.to_thread(_mx_records_sync, domain)


def _finding(status: str, key: str, title: str, detail: str, recommendation: str = "") -> dict[str, Any]:
    return {"status": status, "key": key, "title": title, "detail": detail, "recommendation": recommendation}


# --------------------------------------------------------------------------
# SPF
# --------------------------------------------------------------------------

async def _analyze_spf(domain: str) -> dict[str, Any]:
    lookups = {"count": 0}
    visited: set[str] = set()

    async def walk(name: str, depth: int = 0) -> dict[str, Any] | None:
        if depth > 10 or name in visited:
            return None
        visited.add(name)
        records = [t for t in await _txt_records(name) if t.lower().startswith("v=spf1")]
        if not records:
            return None
        if len(records) > 1:
            return {"record": records[0], "error": "multiple", "mechanisms": []}
        record = records[0]
        terms = record.split()[1:]
        mechanisms = []
        for term in terms:
            term_l = term.lower()
            mech: dict[str, Any] = {"term": term}
            if term_l.startswith(("include:",)):
                mech["type"] = "include"
                mech["domain"] = term.split(":", 1)[1]
                lookups["count"] += 1
                sub = await walk(mech["domain"], depth + 1)
                mech["resolved"] = sub is not None
            elif term_l.startswith("redirect="):
                mech["type"] = "redirect"
                mech["domain"] = term.split("=", 1)[1]
                lookups["count"] += 1
            elif term_l.lstrip("+-~?").startswith(("a", "mx")):
                mech["type"] = term_l.lstrip("+-~?").split(":")[0].split("/")[0]
                lookups["count"] += 1
            elif term_l.lstrip("+-~?").startswith("exists:"):
                mech["type"] = "exists"
                lookups["count"] += 1
            elif term_l.lstrip("+-~?").startswith(("ptr", )):
                mech["type"] = "ptr"
                lookups["count"] += 1
            elif term_l.lstrip("+-~?").startswith(("ip4:", "ip6:")):
                mech["type"] = term_l.lstrip("+-~?").split(":")[0]
            elif term_l.lstrip("+-~?") == "all" or term_l.endswith("all"):
                mech["type"] = "all"
            else:
                mech["type"] = "other"
            mechanisms.append(mech)
        return {"record": record, "mechanisms": mechanisms}

    tree = await walk(domain)
    if tree is None:
        return {
            "present": False,
            "record": None,
            "mechanisms": [],
            "dns_lookups": 0,
            "all_policy": None,
        }

    record = tree.get("record") or ""
    all_match = re.search(r"([-+~?]?)all\b", record, re.IGNORECASE)
    all_policy = (all_match.group(1) or "+") + "all" if all_match else None

    return {
        "present": True,
        "record": record,
        "error": tree.get("error"),
        "mechanisms": tree.get("mechanisms", []),
        "dns_lookups": lookups["count"],
        "lookups_limit": MAX_DNS_LOOKUPS,
        "all_policy": all_policy,
    }


# --------------------------------------------------------------------------
# DMARC
# --------------------------------------------------------------------------

async def _analyze_dmarc(domain: str) -> dict[str, Any]:
    records = [t for t in await _txt_records(f"_dmarc.{domain}") if t.lower().startswith("v=dmarc1")]
    if not records:
        return {"present": False, "record": None}
    record = records[0]
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return {
        "present": True,
        "record": record,
        "p": tags.get("p"),
        "sp": tags.get("sp"),
        "pct": int(tags["pct"]) if tags.get("pct", "").isdigit() else 100,
        "rua": [x.strip() for x in tags.get("rua", "").split(",") if x.strip()],
        "ruf": [x.strip() for x in tags.get("ruf", "").split(",") if x.strip()],
        "adkim": tags.get("adkim", "r"),
        "aspf": tags.get("aspf", "r"),
    }


# --------------------------------------------------------------------------
# DKIM
# --------------------------------------------------------------------------

def _parse_dkim_key(record: str) -> dict[str, Any]:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    info: dict[str, Any] = {
        "version": tags.get("v"),
        "key_type": tags.get("k", "rsa"),
        "hash_algorithms": tags.get("h"),
        "flags": tags.get("t"),
        "revoked": tags.get("p", None) == "",
    }
    pval = tags.get("p")
    if pval:
        try:
            der = base64.b64decode(re.sub(r"\s+", "", pval) + "===")
            bits = None
            algo = info["key_type"]
            if algo == "rsa":
                # DER RSAPublicKey: последовательность двух INTEGER — берём длину модуля
                bits = _rsa_der_bits(der)
                if bits is None:
                    bits = max(0, (len(der) - 38) * 8)  # грубая оценка
            elif algo == "ed25519":
                bits = 256
            info["bits"] = bits
            info["key_valid"] = True
        except Exception:
            info["key_valid"] = False
    return info


def _rsa_der_bits(der: bytes) -> int | None:
    """Оценка длины RSA-модуля из DER (PKCS#1 RSAPublicKey)."""
    try:
        # SEQUENCE { INTEGER modulus, INTEGER exponent } — ищем первый INTEGER
        idx = 0
        if der[0] == 0x30:  # sequence
            idx = 2
            if der[1] & 0x80:
                nlen = der[1] & 0x7F
                idx = 2 + nlen
        if der[idx] == 0x02:  # integer
            int_len = der[idx + 1]
            if int_len & 0x80:
                nlen = int_len & 0x7F
                int_len = int.from_bytes(der[idx + 2: idx + 2 + nlen], "big")
                start = idx + 2 + nlen
            else:
                start = idx + 2
            modulus = der[start:start + int_len]
            if modulus and modulus[0] == 0x00:
                modulus = modulus[1:]
            return len(modulus) * 8
    except Exception:
        return None
    return None


async def _analyze_dkim(domain: str, extra_selectors: list[str] | None = None) -> dict[str, Any]:
    selectors = list(DEFAULT_DKIM_SELECTORS)
    for sel in extra_selectors or []:
        sel = sel.strip().lower()
        if sel and re.fullmatch(r"[a-z0-9._-]{1,63}", sel) and sel not in selectors:
            selectors.append(sel)
    selectors = selectors[: len(DEFAULT_DKIM_SELECTORS) + 5]

    # Проверка десятков селекторов выполняется параллельно, но каждый DNS-запрос
    # живёт в worker-потоке и ограничен коротким lifetime — event loop не блокируется.
    semaphore = asyncio.Semaphore(8)

    async def lookup_selector(selector: str) -> tuple[str, list[str]]:
        async with semaphore:
            try:
                return selector, await _txt_records(f"{selector}._domainkey.{domain}")
            except asyncio.CancelledError:
                raise
            except Exception:
                return selector, []

    try:
        selector_results = await asyncio.wait_for(
            asyncio.gather(*(lookup_selector(selector) for selector in selectors)),
            timeout=15.0,
        )
    except TimeoutError:
        selector_results = []

    found = []
    for selector, records in selector_results:
        for rec in records:
            if "v=dkim1" in rec.lower() or "p=" in rec.lower():
                key_info = _parse_dkim_key(rec)
                found.append({
                    "selector": selector,
                    "record": rec[:400],
                    **key_info,
                })
                break
    return {
        "present": len(found) > 0,
        "checked_selectors": len(selectors),
        "keys": found,
    }


# --------------------------------------------------------------------------
# MTA-STS / TLS-RPT / BIMI
# --------------------------------------------------------------------------

async def _analyze_mta_sts(domain: str) -> dict[str, Any]:
    txt = [t for t in await _txt_records(f"_mta-sts.{domain}") if t.lower().startswith("v=stsv1")]
    result: dict[str, Any] = {
        "dns_record": txt[0] if txt else None,
        "policy": None,
        "policy_error": None,
    }
    if not txt:
        return result
    try:
        resp = await safe_fetch(f"https://mta-sts.{domain}/.well-known/mta-sts.txt", timeout=10)
        body = (resp.get("body") or b"").decode("utf-8", errors="replace")
        policy: dict[str, Any] = {"raw": body[:2000]}
        for line in body.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                key = k.strip().lower()
                if key == "mx":
                    policy.setdefault("mx", []).append(v.strip())
                else:
                    policy[key] = v.strip()
        result["policy"] = policy
    except SsrfError as err:
        result["policy_error"] = f"Политика недоступна: {err}"
    except Exception as err:
        result["policy_error"] = f"Не удалось загрузить политику: {err}"
    return result


async def _analyze_tls_rpt(domain: str) -> dict[str, Any]:
    records = [t for t in await _txt_records(f"_smtp._tls.{domain}") if t.lower().startswith("v=tlsrptv1")]
    if not records:
        return {"present": False}
    rua = re.search(r"rua\s*=\s*([^;]+)", records[0], re.IGNORECASE)
    return {
        "present": True,
        "record": records[0],
        "rua": [x.strip() for x in rua.group(1).split(",")] if rua else [],
    }


async def _analyze_bimi(domain: str) -> dict[str, Any]:
    records = [t for t in await _txt_records(f"default._bimi.{domain}") if t.lower().startswith("v=bimi1")]
    if not records:
        return {"present": False}
    rec = records[0]
    logo = re.search(r"l\s*=\s*([^;\s]+)", rec, re.IGNORECASE)
    cert = re.search(r"a\s*=\s*([^;\s]+)", rec, re.IGNORECASE)
    return {
        "present": True,
        "record": rec,
        "logo_url": logo.group(1) if logo else None,
        "vmc_url": cert.group(1) if cert else None,
    }


# --------------------------------------------------------------------------
# Итоговая оценка
# --------------------------------------------------------------------------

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


async def audit_domain(domain_input: str, selectors: list[str] | None = None) -> dict[str, Any]:
    started = time.monotonic()
    domain = extract_domain(domain_input)
    if selectors and len(selectors) > 5:
        selectors = selectors[:5]

    cache_key = f"{domain}|{','.join(sorted(selectors or []))}"
    cached = emailsec_cache.get(cache_key)
    if cached is not None:
        return cached

    findings: list[dict[str, Any]] = []

    # --- MX --------------------------------------------------------------
    mx = await _mx_records(domain)
    if mx:
        findings.append(_finding("pass", "mx", "MX-записи настроены",
                                 f"Найдено почтовых серверов: {len(mx)} ({', '.join(m['host'] for m in mx[:3])})."))
    else:
        findings.append(_finding("fail", "mx", "MX-записи отсутствуют",
                                 "Домен не объявляет почтовые серверы — либо почта не настроена, либо домен не защищён от использования в фишинге.",
                                 "Если домен не используется для почты, опубликуйте SPF «v=spf1 -all» и DMARC «p=reject»."))

    # --- SPF --------------------------------------------------------------
    spf = await _analyze_spf(domain)
    if not spf["present"]:
        findings.append(_finding("fail", "spf", "SPF-запись отсутствует",
                                 "Любой сервер может отправлять почту от имени домена.",
                                 "Опубликуйте TXT-запись вида «v=spf1 include:<провайдер> -all»."))
    else:
        if spf.get("error") == "multiple":
            findings.append(_finding("fail", "spf_multiple", "Несколько SPF-записей",
                                     "Найдено больше одной TXT-записи «v=spf1» — по RFC это ошибка, SPF считается недействительным.",
                                     "Объедините механизмы в одну запись."))
        lookups = spf["dns_lookups"]
        if lookups > MAX_DNS_LOOKUPS:
            findings.append(_finding("fail", "spf_lookups", f"SPF превышает лимит DNS-запросов ({lookups} > {MAX_DNS_LOOKUPS})",
                                     "RFC 7208 ограничивает механизмы с DNS-lookup десятью — проверка вернёт PermError и письма могут отклоняться.",
                                     "Сократите include-цепочки, используйте ip4/ip6 или SPF-flattening."))
        elif lookups >= 8:
            findings.append(_finding("warn", "spf_lookups", f"SPF близок к лимиту DNS-запросов ({lookups} из {MAX_DNS_LOOKUPS})",
                                     "Добавление ещё одного include превысит лимит RFC 7208.",
                                     "Планируйте сокращение include-цепочек."))
        all_policy = spf.get("all_policy")
        if all_policy == "-all":
            findings.append(_finding("pass", "spf_all", "SPF завершается жёстким «-all»",
                                     "Неавторизованные серверы будут отклонены."))
        elif all_policy == "~all":
            findings.append(_finding("warn", "spf_all", "SPF использует мягкий «~all»",
                                     "SoftFail лишь помечает письма, но не запрещает подделку.",
                                     "Перейдите на «-all», когда убедитесь, что все легитимные отправители перечислены."))
        elif all_policy in {"+all", "?all"} or all_policy is None:
            findings.append(_finding("fail", "spf_all", f"SPF фактически не ограничивает отправителей ({all_policy or 'нет all'})",
                                     "Запись разрешает отправку с любых серверов или не содержит механизма all.",
                                     "Завершайте запись «-all»."))

    # --- DMARC -------------------------------------------------------------
    dmarc = await _analyze_dmarc(domain)
    if not dmarc["present"]:
        findings.append(_finding("fail", "dmarc", "DMARC-запись отсутствует",
                                 "Получатели не знают, как обрабатывать письма с подделанным доменом.",
                                 "Опубликуйте «v=DMARC1; p=quarantine» или строже, с адресом rua для отчётов."))
    else:
        p = (dmarc.get("p") or "").lower()
        if p == "reject":
            findings.append(_finding("pass", "dmarc", "DMARC-политика reject",
                                     "Подделанные письма отклоняются получателями — максимальная защита."))
        elif p == "quarantine":
            findings.append(_finding("warn", "dmarc", "DMARC-политика quarantine",
                                     "Подделки попадают в спам, но не отклоняются полностью.",
                                     "После анализа отчётов перейдите на p=reject."))
        else:
            findings.append(_finding("fail", "dmarc", "DMARC-политика none",
                                     "p=none лишь наблюдает — подделка домена ничем не ограничена.",
                                     "Перейдите на p=quarantine, затем на p=reject."))
        if dmarc.get("pct", 100) < 100:
            findings.append(_finding("warn", "dmarc_pct", f"DMARC применяется к {dmarc['pct']}% писем",
                                     "Часть трафика проверяется выборочно — подделка может проходить.",
                                     "Установите pct=100 или уберите тег pct."))
        if not dmarc.get("rua"):
            findings.append(_finding("warn", "dmarc_rua", "Не указан адрес агрегированных отчётов (rua)",
                                     "Без rua вы не видите, кто отправляет почту от имени домена.",
                                     "Добавьте rua=mailto:dmarc@<домен>."))

    # --- DKIM --------------------------------------------------------------
    dkim = await _analyze_dkim(domain, selectors)
    if not dkim["present"]:
        findings.append(_finding("warn", "dkim", "DKIM-ключи не найдены",
                                 f"Проверено селекторов: {dkim['checked_selectors']}. Возможно, используется нестандартный селектор — передайте его в параметре selectors.",
                                 "Включите DKIM-подпись у почтового провайдера и опубликуйте ключ."))
    else:
        weak = [k for k in dkim["keys"] if k.get("key_type") == "rsa" and k.get("bits") and k["bits"] < 2048]
        revoked = [k for k in dkim["keys"] if k.get("revoked")]
        strong = [k for k in dkim["keys"] if k.get("key_type") == "ed25519" or (k.get("bits") or 0) >= 2048]
        if weak:
            findings.append(_finding("warn", "dkim_weak", "DKIM-ключ RSA короче 2048 бит",
                                     f"Слабые селекторы: {', '.join(k['selector'] for k in weak)} — ключи длиной {weak[0].get('bits')} бит считаются недостаточными.",
                                     "Перегенерируйте ключи длиной 2048+ бит или ed25519."))
        elif strong:
            findings.append(_finding("pass", "dkim", "DKIM-ключи найдены",
                                     f"Селекторы: {', '.join(k['selector'] for k in dkim['keys'][:5])}."))
        if revoked:
            findings.append(_finding("warn", "dkim_revoked", "Найдены отозванные DKIM-ключи",
                                     f"Селекторы с пустым p=: {', '.join(k['selector'] for k in revoked)} — они не используются для подписи.",
                                     "Это нормально при ротации, но проверьте, что активный ключ опубликован."))

    # --- MTA-STS / TLS-RPT / BIMI ------------------------------------------
    mta_sts = await _analyze_mta_sts(domain)
    if mta_sts["dns_record"] and mta_sts.get("policy"):
        mode = (mta_sts["policy"].get("mode") or "").lower()
        if mode == "enforce":
            findings.append(_finding("pass", "mta_sts", "MTA-STS в режиме enforce",
                                     "Почтовые серверы обязаны использовать TLS при доставке к вам."))
        elif mode in {"testing", "none"}:
            findings.append(_finding("warn", "mta_sts", f"MTA-STS в тестовом режиме ({mode or 'не указан'})",
                                     "Политика опубликована, но не принуждает к TLS.",
                                     "После проверки переведите mode в enforce."))
        else:
            findings.append(_finding("warn", "mta_sts", "MTA-STS опубликован, режим не определён",
                                     "Проверьте корректность файла политики."))
    elif mta_sts["dns_record"]:
        findings.append(_finding("warn", "mta_sts", "MTA-STS-запись есть, но политика недоступна",
                                 mta_sts.get("policy_error") or "Не удалось загрузить mta-sts.txt.",
                                 "Проверьте HTTPS-доступность mta-sts.<домен> и путь /.well-known/mta-sts.txt."))
    else:
        findings.append(_finding("warn", "mta_sts", "MTA-STS не настроен",
                                 "Доставка писем к вам может происходить без шифрования (даунгрейд-атаки).",
                                 "Опубликуйте политику MTA-STS в режиме enforce."))

    tls_rpt = await _analyze_tls_rpt(domain)
    if tls_rpt["present"]:
        findings.append(_finding("pass", "tls_rpt", "TLS-RPT настроен",
                                 "Вы получаете отчёты о проблемах TLS при доставке почты."))
    else:
        findings.append(_finding("warn", "tls_rpt", "TLS-RPT не настроен",
                                 "Нет отчётности о сбоях TLS при доставке — проблемы шифрования останутся незамеченными.",
                                 "Опубликуйте запись _smtp._tls с rua=mailto:…"))

    bimi = await _analyze_bimi(domain)
    if bimi["present"]:
        findings.append(_finding("pass", "bimi", "BIMI настроен",
                                 "Логотип бренда отображается в поддерживающих почтовых клиентах."))

    result = {
        "domain": domain,
        "grade": _grade(findings),
        "mx": mx,
        "spf": spf,
        "dmarc": dmarc,
        "dkim": dkim,
        "mta_sts": mta_sts,
        "tls_rpt": tls_rpt,
        "bimi": bimi,
        "findings": findings,
        "duration_ms": round((time.monotonic() - started) * 1000, 1),
    }
    emailsec_cache.set(cache_key, result)
    return result
