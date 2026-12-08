"""Справочник портов: загрузка ports.json.gz, поиск/фильтрация, экспорт.

Датасет: cyberhunter.fr (CC BY 4.0) — атрибуция отдаётся в каждом ответе.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
from pathlib import Path
from typing import Any

DATA_FILE = Path(__file__).resolve().parent.parent / "data" / "ports.json.gz"

_cache: dict[str, Any] | None = None


def load_dataset() -> dict[str, Any]:
    global _cache
    if _cache is None:
        with gzip.open(DATA_FILE, "rt", encoding="utf-8") as fh:
            _cache = json.load(fh)
    return _cache


def _port_range(port: int) -> str:
    if port <= 1023:
        return "well-known"
    if port <= 49151:
        return "registered"
    return "dynamic"


def search_ports(
    q: str | None = None,
    protocol: str | None = None,
    category: str | None = None,
    range_filter: str | None = None,
    risk: str | None = None,
    sort: str = "port",
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    ds = load_dataset()
    entries = ds["ports"]

    q_lower = (q or "").strip().lower()
    filtered = []
    for e in entries:
        if q_lower:
            in_text = (
                q_lower in e["name"].lower()
                or any(q_lower in s.lower() for s in e["services"])
                or q_lower in (e.get("summary") or "").lower()
                or q_lower == str(e["port"])
            )
            if not in_text:
                continue
        if protocol and protocol.lower() not in [p.lower() for p in e["protocols"]]:
            continue
        if category and e["category"] != category:
            continue
        if range_filter and _port_range(e["port"]) != range_filter:
            continue
        if risk and (e["risk"] or {}).get("level") != risk:
            continue
        filtered.append(e)

    reverse = sort.startswith("-")
    key = sort.lstrip("-")
    if key == "risk":
        # по умолчанию наиболее рискованные первыми; "-risk" — наоборот
        filtered.sort(key=lambda e: (e["risk"] or {}).get("score", 0), reverse=not reverse)
    elif key == "name":
        filtered.sort(key=lambda e: e["name"].lower(), reverse=reverse)
    else:
        filtered.sort(key=lambda e: e["port"], reverse=reverse)

    total = len(filtered)
    page = filtered[offset: offset + limit]
    return {
        "attribution": ds.get("attribution"),
        "license": ds.get("license"),
        "total": total,
        "count": len(page),
        "offset": offset,
        "limit": limit,
        "results": page,
    }


def get_port(port: int) -> dict[str, Any] | None:
    ds = load_dataset()
    for e in ds["ports"]:
        if e["port"] == port:
            return {**e, "range": _port_range(port), "attribution": ds.get("attribution"), "license": ds.get("license")}
    return None


def export_csv(entries: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["port", "end", "name", "services", "protocols", "category", "risk_level", "risk_score", "encrypted", "official", "summary", "hardening"])
    for e in entries:
        writer.writerow([
            e["port"],
            e.get("end", ""),
            e["name"],
            "|".join(e["services"]),
            "|".join(e["protocols"]),
            e["category"],
            (e["risk"] or {}).get("level", ""),
            (e["risk"] or {}).get("score", ""),
            e.get("encrypted") or "",
            "yes" if e.get("official") else "no",
            e.get("summary") or "",
            e.get("hardening") or "",
        ])
    return buf.getvalue()


def filter_all(
    q: str | None = None,
    protocol: str | None = None,
    category: str | None = None,
    range_filter: str | None = None,
    risk: str | None = None,
) -> list[dict[str, Any]]:
    return search_ports(q=q, protocol=protocol, category=category, range_filter=range_filter, risk=risk, limit=100000)["results"]
