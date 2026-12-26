# -*- coding: utf-8 -*-
"""Сборка установщика ZapTune.

Результат:
  dist\\ZapTune.exe        — основное приложение (onefile, noconsole, uac-admin)
  dist\\Uninstall.exe      — деинсталлятор (кладётся в папку установки)
  dist\\ZapTuneSetup.exe   — установщик: кладёт всё необходимое в C:\\ZapTune

Запуск:  python build_installer.py            (полная сборка)
         python build_installer.py --skip-exe (не пересобирать ZapTune.exe)
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

APP_DIR = Path(__file__).resolve().parent
DIST = APP_DIR / "dist"
BUILD = APP_DIR / "build_installer"
PAYLOAD = APP_DIR / "build_payload"
INST = APP_DIR / "installer"
WARP_BIN = APP_DIR / "warp_bin"
SINGBOX_VERSION = "1.12.12"
SINGBOX_URL = (
    "https://github.com/SagerNet/sing-box/releases/download/"
    f"v{SINGBOX_VERSION}/sing-box-{SINGBOX_VERSION}-windows-amd64.zip"
)
EXCLUDES = ["tkinter"]  # для неустановочных сборок tkinter не нужен


def app_version() -> str:
    try:
        txt = (APP_DIR / "engine.py").read_text(encoding="utf-8")
        m = re.search(r'APP_VERSION\s*=\s*"([^"]+)"', txt)
        if m:
            return m.group(1)
    except Exception:
        pass
    return "1.0.0"


def run(cmd, **kw):
    p = subprocess.run(cmd, **kw)
    return p.returncode


def build_pyinstaller(name: str, script: Path, add_args: list, excludes=None, console=False) -> bool:
    work = BUILD / name
    cmd = [
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
        "--onefile", "--console" if console else "--noconsole",
        "--name", name,
        "--distpath", str(DIST),
        "--workpath", str(work),
        "--specpath", str(work),
        "--icon", str(APP_DIR / "icon.ico"),
    ]
    for ex in (excludes if excludes is not None else EXCLUDES):
        cmd += ["--exclude-module", ex]
    cmd += list(add_args)
    cmd.append(str(script))
    rc = run(cmd, cwd=str(APP_DIR))
    return rc == 0 and (DIST / f"{name}.exe").is_file()


def ensure_warp_bin() -> list:
    """Готовит warp_bin: sing-box.exe + wintun.dll (+ лицензия). Возвращает список предупреждений."""
    warns = []
    WARP_BIN.mkdir(parents=True, exist_ok=True)
    sb = WARP_BIN / "sing-box.exe"
    lic = WARP_BIN / "sing-box.LICENSE.txt"
    if not sb.is_file():
        print(f"Скачиваю sing-box {SINGBOX_VERSION}…")
        tmp = BUILD / "_sb_download"
        if tmp.exists():
            shutil.rmtree(tmp, ignore_errors=True)
        tmp.mkdir(parents=True, exist_ok=True)
        try:
            req = urllib.request.Request(SINGBOX_URL, headers={"User-Agent": "ZapTuneBuild"})
            zp = tmp / "sing-box.zip"
            with urllib.request.urlopen(req, timeout=180) as r, open(zp, "wb") as f:
                shutil.copyfileobj(r, f)
            with zipfile.ZipFile(zp) as z:
                exe_name = next((n for n in z.namelist() if n.lower().endswith("sing-box.exe")), None)
                if not exe_name:
                    raise RuntimeError("в архиве нет sing-box.exe")
                with z.open(exe_name) as src, open(sb, "wb") as dst:
                    shutil.copyfileobj(src, dst)
                lic_name = next((n for n in z.namelist() if n.lower().endswith("/license")), None)
                if lic_name:
                    lic.write_bytes(z.read(lic_name))
        except Exception as e:  # noqa: BLE001
            warns.append(f"sing-box не скачан: {e}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    wintun = WARP_BIN / "wintun.dll"
    if not wintun.is_file():
        for d in (Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Cloudflare" / "Cloudflare WARP",
                  Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Cloudflare" / "Cloudflare WARP"):
            src = d / "wintun.dll"
            if src.is_file():
                shutil.copy2(src, wintun)
                break
    if not wintun.is_file():
        # запасной вариант для CI: скачать wintun с wintun.net
        tmp = BUILD / "_wintun_download"
        try:
            if tmp.exists():
                shutil.rmtree(tmp, ignore_errors=True)
            tmp.mkdir(parents=True, exist_ok=True)
            req = urllib.request.Request("https://www.wintun.net/builds/wintun-0.14.1.zip", headers={"User-Agent": "ZapTuneBuild"})
            zp = tmp / "wintun.zip"
            with urllib.request.urlopen(req, timeout=90) as r, open(zp, "wb") as f:
                shutil.copyfileobj(r, f)
            with zipfile.ZipFile(zp) as z:
                name = next((n for n in z.namelist() if n.lower().endswith("bin/amd64/wintun.dll")), None)
                if name:
                    with z.open(name) as src, open(wintun, "wb") as dst:
                        shutil.copyfileobj(src, dst)
        except Exception as e:  # noqa: BLE001
            warns.append(f"wintun.dll не получен: {e}")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    if not sb.is_file():
        warns.append("в сборке нет warp/sing-box.exe — раздельный туннель придётся установить из UI")
    if not wintun.is_file():
        warns.append("в сборке нет warp/wintun.dll — раздельный туннель не сможет создать TUN")
    return warns


def prepare_payload(version: str) -> list:
    warns = []
    if PAYLOAD.exists():
        shutil.rmtree(PAYLOAD)
    PAYLOAD.mkdir(parents=True)
    # обязательные файлы
    for name in ("ZapTune.exe", "Uninstall.exe", "icon.ico", "README.md", "LICENSE.txt"):
        src = DIST / name if name in ("ZapTune.exe", "Uninstall.exe") else APP_DIR / name
        if src.is_file():
            shutil.copy2(src, PAYLOAD / name)
        else:
            warns.append(f"нет файла {name}")
    # пользовательские пресеты
    if (APP_DIR / "presets").is_dir():
        shutil.copytree(APP_DIR / "presets", PAYLOAD / "presets")
    # Flowseal 2.0.0 (рантайм + .bat-пресеты)
    if (APP_DIR / "flowseal2").is_dir():
        shutil.copytree(APP_DIR / "flowseal2", PAYLOAD / "flowseal2")
    # собственный движок zapret (winws2, lua, lists, bin, пресеты, dnscrypt-proxy)
    if (APP_DIR / "runtime" / "zapret" / "exe" / "winws2.exe").is_file():
        shutil.copytree(APP_DIR / "runtime", PAYLOAD / "runtime")
    elif not (APP_DIR / "runtime").is_dir():
        warns.append("нет папки runtime — выполните python prepare_runtime.py")
    else:
        warns.append("runtime неполный (нет runtime\\zapret\\exe\\winws2.exe)")
    # WARP split tunneling: sing-box + wintun
    if (WARP_BIN / "sing-box.exe").is_file():
        shutil.copytree(WARP_BIN, PAYLOAD / "warp")
    # пустая папка данных (создастся при работе, но пусть будет)
    (PAYLOAD / "data").mkdir(exist_ok=True)
    (PAYLOAD / "data" / "README.txt").write_text(
        "Здесь ZapTune хранит настройки, конфиги, журналы и состояние.\n", encoding="utf-8")
    return warns


def main() -> int:
    t0 = time.time()
    args = sys.argv[1:]
    skip_exe = "--skip-exe" in args
    version = app_version()
    DIST.mkdir(exist_ok=True)
    INST.mkdir(exist_ok=True)
    BUILD.mkdir(exist_ok=True)
    # версия для установщика/деинсталлятора
    (INST / "_version.py").write_text(f'VERSION = "{version}"\n', encoding="utf-8")
    print(f"ZapTune {version}: сборка установщика")

    # 1) основное приложение
    if not skip_exe or not (DIST / "ZapTune.exe").is_file():
        print("Сборка ZapTune.exe…")
        if run([sys.executable, str(APP_DIR / "build_exe.py")], cwd=str(APP_DIR)) != 0:
            print("Ошибка сборки ZapTune.exe")
            return 1
    if not (DIST / "ZapTune.exe").is_file():
        print("Нет dist\\ZapTune.exe")
        return 1

    # 2) деинсталлятор
    print("Сборка Uninstall.exe…")
    build_pyinstaller("Uninstall", INST / "uninstall_app.py",
                      add_args=["--paths", str(INST), "--hidden-import", "_version"],
                      excludes=["numpy", "PIL", "pandas", "matplotlib", "scipy", "tensorflow", "torch", "httpx", "h2", "cryptography"])
    if not (DIST / "Uninstall.exe").is_file():
        print("Ошибка сборки Uninstall.exe")
        return 1

    # 3) WARP-компоненты и payload
    warns = ensure_warp_bin()
    warns += prepare_payload(version)

    # 4) установщик
    print("Сборка ZapTuneSetup.exe…")
    build_pyinstaller("ZapTuneSetup", INST / "setup_app.py",
                      add_args=["--paths", str(INST), "--hidden-import", "_version",
                                "--add-data", f"{PAYLOAD};payload"],
                      excludes=["numpy", "PIL", "pandas", "matplotlib", "scipy", "tensorflow", "torch"])
    if not (DIST / "ZapTuneSetup.exe").is_file():
        print("Ошибка сборки ZapTuneSetup.exe")
        return 1

    print("\nГотово за %.0f с:" % (time.time() - t0))
    for name in ("ZapTune.exe", "Uninstall.exe", "ZapTuneSetup.exe"):
        f = DIST / name
        if f.is_file():
            print(f"  {f}  ({f.stat().st_size / (1024 * 1024):.1f} МБ)")
    if warns:
        print("Предупреждения:")
        for w in warns:
            print("  •", w)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
