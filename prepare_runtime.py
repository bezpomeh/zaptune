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
