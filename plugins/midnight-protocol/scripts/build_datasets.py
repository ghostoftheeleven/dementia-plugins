#!/usr/bin/env python3
"""Сборка датасетов Midnight Protocol из официальных открытых источников.

- ports.json.gz: cyberhunter.fr (CC BY 4.0), нормализация полей.
- lolbas.json: lolbas-project.github.io (официальный API), компактная нормализация.

Запуск: python scripts/build_datasets.py
"""
from __future__ import annotations

import gzip
import json
import sys
import urllib.request
from pathlib import Path

DATA_DIR = Path(__file__).resolve().parent.parent / "midnight" / "data"

PORTS_URL = "https://cyberhunter.fr/api/ports?format=json"
LOLBAS_URL = "https://lolbas-project.github.io/api/lolbas.json"

# Рекомендации по защите в зависимости от категории/уровня риска — общий шаблон,
# применяется только когда у источника нет собственного текста.
HARDENING_BY_RISK = {
    "critical": "Немедленно закройте порт на периметре, если сервис не используется; переведите доступ за VPN/allowlist, включите строгую аутентификацию и журналирование, обновите сервис до актуальной версии.",
    "high": "Ограничьте доступ к порту списком доверенных адресов, отключите анонимный доступ, включите шифрование и мониторинг подключений.",
    "medium": "Откройте порт только там, где сервис действительно необходим; проверьте конфигурацию по умолчанию и права доступа.",
    "low": "Держите сервис обновлённым и ограничивайте доступ по принципу наименьших привилегий.",
    "info": "Стандартные меры гигиены: актуальные версии ПО и минимально необходимая сетевая доступность.",
}


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "midnight-protocol-dataset-builder/2.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def build_ports() -> int:
    raw = json.loads(fetch(PORTS_URL).decode("utf-8"))
    entries = raw["data"]
    out = []
    for e in entries:
        risk = e.get("risk") or {}
        level = risk.get("level") or "info"
        score = risk.get("score")
        if score is None:
            score = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}.get(level, 1)
        item = {
            "port": e["port"],
            "name": e.get("name") or "",
            "services": e.get("services") or [],
            "protocols": e.get("protocols") or [],
            "category": e.get("category") or "other",
            "risk": {"score": score, "level": level},
            "encrypted": e.get("encrypted"),
            "official": bool(e.get("official")),
            "summary": e.get("summary") or "",
            "hardening": e.get("hardening") or HARDENING_BY_RISK.get(level, HARDENING_BY_RISK["info"]),
        }
        if e.get("end"):
            item["end"] = e["end"]
        out.append(item)
    out.sort(key=lambda x: x["port"])
    payload = {
        "attribution": "Датасет портов: cyberhunter.fr, лицензия CC BY 4.0 (https://cyberhunter.fr), нормализовано для Midnight Protocol",
        "license": "CC BY 4.0",
        "source": PORTS_URL,
        "count": len(out),
        "ports": out,
    }
    blob = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    with gzip.open(DATA_DIR / "ports.json.gz", "wb", compresslevel=9) as fh:
        fh.write(blob)
    return len(out)


def build_lolbas() -> int:
    raw = json.loads(fetch(LOLBAS_URL).decode("utf-8"))
    out = []
    for entry in raw:
        commands = []
        for cmd in entry.get("Commands") or []:
            commands.append({
                "command": cmd.get("Command") or "",
                "description": cmd.get("Description") or cmd.get("Usecase") or "",
                "category": cmd.get("Category") or "",
                "mitre_id": cmd.get("MitreID") or "",
            })
        paths = [p.get("Path") for p in (entry.get("Full_Path") or []) if p.get("Path")]
        name = entry.get("Name") or ""
        out.append({
            "name": name,
            "description": (entry.get("Description") or "").strip(),
            "paths": paths,
            "commands": commands,
            "url": "https://lolbas-project.github.io/lolbas/Binaries/%s/" % name.rsplit(".", 1)[0]
            if "." in name else "https://lolbas-project.github.io/",
        })
    out.sort(key=lambda x: x["name"].lower())
    payload = {
        "attribution": "LOLBAS Project (https://lolbas-project.github.io), лицензия MIT",
        "license": "MIT",
        "source": LOLBAS_URL,
        "count": len(out),
        "entries": out,
    }
    (DATA_DIR / "lolbas.json").write_text(
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")), encoding="utf-8"
    )
    return len(out)


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    n_ports = build_ports()
    print(f"ports.json.gz: {n_ports} записей")
    n_lolbas = build_lolbas()
    print(f"lolbas.json: {n_lolbas} записей")


if __name__ == "__main__":
    sys.exit(main())
