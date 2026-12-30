# -*- coding: utf-8 -*-
"""Сборка ZapTune (PyInstaller, onedir: dist\\ZapTune\\ZapTune.exe + _internal, без консоли,
с запросом прав администратора).

Раньше exe собирался как onefile и при каждом запуске распаковывал ~75 МБ / ~800 файлов в %TEMP%
(на слабых ПК это 5–15 с до появления окна). Onedir-сборка стартует сразу, без распаковки.

Запуск:  python build_exe.py
Результат:  dist\\ZapTune\\ — готовая портативная папка: ZapTune.exe, _internal\\, runtime\\,
             flowseal2\\, presets\\, icon.ico, README.md, LICENSE.txt.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import time
from pathlib import Path

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

APP_DIR = Path(__file__).resolve().parent
DIST_DIR = APP_DIR / "dist"
BUILD_DIR = APP_DIR / "build"
APP_OUT = DIST_DIR / "ZapTune"
EXE_PATH = APP_OUT / "ZapTune.exe"
# Внешние папки кладём рядом с exe (а не внутрь _internal): так же устроена установленная
# версия C:\ZapTune, и они не дублируются в установщике.
EXTERNAL_DIRS = ("runtime", "flowseal2", "presets")
EXTERNAL_FILES = ("icon.ico", "README.md", "LICENSE.txt")


def main() -> int:
    if not (APP_DIR / "server.py").is_file():
        print("Не найден server.py рядом с build_exe.py")
        return 1
    try:
        import PyInstaller  # noqa: F401
    except Exception:
        print("PyInstaller не установлен. Выполните: python -m pip install pyinstaller")
        return 1

    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean",
        "--onedir", "--noconsole", "--uac-admin",
        "--name", "ZapTune",
        "--distpath", str(DIST_DIR),
        "--workpath", str(BUILD_DIR),
        "--specpath", str(BUILD_DIR),
        "--add-data", f"{APP_DIR / 'static'};static",
        "--add-data", f"{APP_DIR / 'icon.ico'};.",
        "--hidden-import", "tgws",
        "--hidden-import", "pystray._win32",
        "--hidden-import", "updater",
        "--hidden-import", "warp",
        "--hidden-import", "orch",
        "--hidden-import", "orchestra",
        "--hidden-import", "desktop",
        "--hidden-import", "webview.platforms.edgechromium",
        "--hidden-import", "webview.platforms.winforms",
        "--collect-all", "webview",
        "--collect-all", "pythonnet",
        "--collect-all", "clr_loader",
        "--collect-submodules", "tgws",
        "--collect-submodules", "pystray",
        "--collect-submodules", "PIL",
        "--collect-submodules", "httpx",
        "--collect-submodules", "httpcore",
        "--collect-submodules", "h2",
        "--collect-submodules", "hpack",
        "--collect-submodules", "hyperframe",
        "--collect-submodules", "h11",
        "--collect-submodules", "anyio",
        "--collect-data", "certifi",
        # лишнее тяжёлое в exe не тащим
        "--exclude-module", "tkinter",
        "--exclude-module", "numpy",
        "--exclude-module", "pandas",
        "--exclude-module", "matplotlib",
        "--exclude-module", "scipy",
        "--exclude-module", "tensorflow",
        "--exclude-module", "torch",
        "--exclude-module", "unittest",
        "--exclude-module", "pydoc",
    ]
    icon = APP_DIR / "icon.ico"
    if icon.is_file():
        cmd += ["--icon", str(icon)]
    cmd.append(str(APP_DIR / "server.py"))

    t0 = time.time()
    print("PyInstaller:", " ".join(f'"{c}"' if " " in c else c for c in cmd[2:8]), "...")
    p = subprocess.run(cmd, cwd=str(APP_DIR))
    if p.returncode != 0 or not EXE_PATH.is_file():
        print("Сборка не удалась, код:", p.returncode)
        return 1
    # старый onefile-exe из прошлых сборок больше не нужен
    try:
        old_exe = DIST_DIR / "ZapTune.exe"
        if old_exe.is_file():
            old_exe.unlink()
    except Exception:
        pass
    # внешние папки и файлы рядом с exe (портативная папка = как установленная версия)
    for name in EXTERNAL_DIRS:
        src = APP_DIR / name
        dst = APP_OUT / name
        if src.is_dir():
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(src, dst)
        else:
            print(f"Предупреждение: нет папки {name} — сборка будет неполной")
    for name in EXTERNAL_FILES:
        src = APP_DIR / name
        if src.is_file():
            shutil.copy2(src, APP_OUT / name)
    size_mb = sum(f.stat().st_size for f in APP_OUT.rglob("*") if f.is_file()) / (1024 * 1024)
    print(f"Готово за {time.time() - t0:.0f} с: {APP_OUT}  ({size_mb:.1f} МБ)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
