# -*- coding: utf-8 -*-
"""Готовит собственный рантайм ZapTune в папке runtime\\zapret (независимость от C:\\Zapret\\Dev).

Копирует только необходимые открытые компоненты:
  exe\\   — winws2.exe, winws.exe, WinDivert.dll, Monkey64.sys, dnscrypt-proxy.exe (+ лицензия)
  bin\\   — блобы (fake_tls, quic, tls_clienthello ...)
  lua\\   — официальные lua-скрипты zapret
  lists\\ — списки доменов/ipset, используемые пресетами
  windivert.filter\\ — raw-фильтры WinDivert
  presets\\winws2_builtin\\ — Flowseal 1.10.3 (general*1.10.3*) и ALL TCP & UDP*
  presets\\winws2\\ — пресеты «by tryapochka*»
  system\\dns_provider_addresses.json — список DNS-провайдеров

Источник по умолчанию — C:\\Zapret\\Dev (или --source). Запуск: python prepare_runtime.py
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

APP_DIR = Path(__file__).resolve().parent
DST = APP_DIR / "runtime" / "zapret"
DEFAULT_SRC = Path(r"C:\Zapret\Dev")

EXE_FILES = ["winws2.exe", "winws.exe", "WinDivert.dll", "Monkey64.sys",
             "dnscrypt-proxy.exe", "dnscrypt-proxy.LICENSE.txt"]

# Пресеты сообщества/с форума (из библиотеки пресетов официального ZapretGUI) + свежие Flowseal 2.47/1.9.x.
# Добавляются в кандидаты ZapTune как источник «Сообщество».
COMMUNITY_PRESETS = [
    "Preset X (game filter).txt",
    "Preset X v2 (game filter).txt",
    "Preset X v3 (game filter).txt",
    "Preset XY (game filter).txt",
    "Ultimate Main Riot + Valorant (game filter).txt",
    "Universal V5.txt",
    "Ростелеком.txt",
    "special for loop-uh.txt",
    "TESTERSKIY BY SSB.txt",
    "Gaming (game filter).txt",
    "Dead by Daylight (game filter).txt",
    "Dead by Daylight v2 (game filter).txt",
    "Default (game filter).txt",
    "Default v1 (game filter).txt",
    "Default v2 (game filter).txt",
    "Default v3 (game filter).txt",
    "Default v4 (game filter).txt",
    "Default v5 (game filter).txt",
    "Default + YouTube no QUIC + wssize (game filter).txt",
    "Default + YouTube no QUIC + wssize_fixer (game filter).txt",
    "Default + YouTube no QUIC + wssize_ramp (game filter).txt",
    "Default multisplit_sni (game filter).txt",
    "Default multisplit_stun (game filter).txt",
    "complex multidisorder (game filter).txt",
    "Send + Syndata (game filter).txt",
    "Syndata + MultiDisorder legacy (game filter).txt",
    "Syndata + MultiDisorder legacy WoW (game filter).txt",
    "slow disorder.txt",
    "slow split.txt",
    "tls records.txt",
    "fake close.txt",
    "protocol mask (stun).txt",
    "general ALT (game filter).txt",
    "general ALT2 + syndata.txt",
    "general ALT3 (game filter).txt",
    "general FAKE TLS AUTO 1.9.9 (game filter).txt",
    "general SIMPLE FAKE ALT2 (game filter).txt",
    "general ALT10 (game filter).txt",
]

NOTICE = """ZapTune runtime (собственная копия открытых компонентов)
=========================================================
Собрано из открытых исходников; ZapTune не требует установленного Zapret GUI.

* winws.exe, winws2.exe, lua\\, lists\\, bin\\, windivert.filter\\, presets\\ — zapret
  (bol-van/zapret, лицензия MIT) и адаптированные пресеты Flowseal 1.10.3
  (Flowseal/zapret-discord-youtube, MIT).
* WinDivert.dll, Monkey64.sys — WinDivert (basil00/WinDivert, лицензия LGPLv3/GPLv2).
* dnscrypt-proxy.exe — dnscrypt-proxy (DNSCrypt/dnscrypt-proxy, лицензия ISC,
  текст в exe\\dnscrypt-proxy.LICENSE.txt).
* Пресеты «by tryapochka*» — пользовательские пресеты из комплекта автора.
* runtime\\orchestra\\ — официальный orchestra runtime (конфигурация оркестратора Zapret:
  orchestra.runtime.txt, whitelist.txt, hints.tsv и др.), bol-van/zapret (MIT).
"""


def copy_tree(src: Path, dst: Path):
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))


def build(src: Path) -> int:
    if not (src / "exe" / "winws2.exe").is_file():
        print(f"Не найден источник {src}\\exe\\winws2.exe")
        return 1
    if DST.exists():
        shutil.rmtree(DST)
    (DST / "exe").mkdir(parents=True)
    missing = []
    for name in EXE_FILES:
        f = src / "exe" / name
        if f.is_file():
            shutil.copy2(f, DST / "exe" / name)
        else:
            missing.append(name)
    # bin, lua, lists, windivert.filter — целиком
    for d in ("bin", "lua", "lists", "windivert.filter"):
        if (src / d).is_dir():
            copy_tree(src / d, DST / d)
        else:
            missing.append(d + "/")
    # пресеты: только нужные семейства
    b_src = src / "presets" / "winws2_builtin"
    b_dst = DST / "presets" / "winws2_builtin"
    b_dst.mkdir(parents=True)
    if b_src.is_dir():
        for pat in ("ALL TCP*.txt", "general*1.10.3*.txt"):
            for f in b_src.glob(pat):
                shutil.copy2(f, b_dst / f.name)
        for name in COMMUNITY_PRESETS:
            f = b_src / name
            if f.is_file():
                shutil.copy2(f, b_dst / f.name)
            else:
                missing.append("community: " + name)
    else:
        missing.append("presets/winws2_builtin/")
    u_src = src / "presets" / "winws2"
    u_dst = DST / "presets" / "winws2"
    u_dst.mkdir(parents=True)
    if u_src.is_dir():
        for f in u_src.glob("by tryapochka*.txt"):
            shutil.copy2(f, u_dst / f.name)
    (DST / "system").mkdir(parents=True)
    prov = src / "system" / "dns_provider_addresses.json"
    if prov.is_file():
        shutil.copy2(prov, DST / "system" / "dns_provider_addresses.json")
    else:
        missing.append("system/dns_provider_addresses.json")
    # официальный orchestra runtime (шаблон + данные) для движка «Оркестратор Zapret»
    orc_dst = APP_DIR / "runtime" / "orchestra"
    orc_src_rt = src / "user" / "lua" / "orchestra.runtime.txt"
    orc_src_dir = src / "user" / "orchestra"
    if orc_src_rt.is_file():
        orc_dst.mkdir(parents=True, exist_ok=True)
        shutil.copy2(orc_src_rt, orc_dst / "orchestra.runtime.txt")
        wl = src / "user" / "lua" / "whitelist.txt"
        if wl.is_file():
            shutil.copy2(wl, orc_dst / "whitelist.txt")
        for name in ("hints.tsv", "hints.json", "skip-pass.txt", "site_apps.json", "closed-ips.txt", "redirects.json"):
            f = orc_src_dir / name
            if f.is_file():
                shutil.copy2(f, orc_dst / name)
    (DST / "README_RUNTIME.txt").write_text(NOTICE, encoding="utf-8")
    total = sum(f.stat().st_size for f in DST.rglob("*") if f.is_file())
    files = sum(1 for f in DST.rglob("*") if f.is_file())
    print(f"runtime готов: {DST}  ({files} файлов, {total / (1024 * 1024):.1f} МБ)")
    if missing:
        print("Не найдено в источнике:", ", ".join(missing))
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", default=str(DEFAULT_SRC))
    a = ap.parse_args()
    return build(Path(a.source))


if __name__ == "__main__":
    raise SystemExit(main())
