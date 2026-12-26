# -*- coding: utf-8 -*-
"""Сборка ZapTune.exe (PyInstaller, onefile, без консоли, с запросом прав администратора).

Запуск:  python build_exe.py
Результат:  dist\\ZapTune.exe  (рядом можно положить папку presets со своими пресетами).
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
EXE_PATH = DIST_DIR / "ZapTune.exe"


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
        "--onefile", "--noconsole", "--uac-admin",
        "--name", "ZapTune",
        "--distpath", str(DIST_DIR),
        "--workpath", str(BUILD_DIR),
        "--specpath", str(BUILD_DIR),
        "--add-data", f"{APP_DIR / 'static'};static",
        "--add-data", f"{APP_DIR / 'presets'};presets",
        "--add-data", f"{APP_DIR / 'flowseal2'};flowseal2",
        "--add-data", f"{APP_DIR / 'runtime'};runtime",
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
    size_mb = EXE_PATH.stat().st_size / (1024 * 1024)
    print(f"Готово за {time.time() - t0:.0f} с: {EXE_PATH}  ({size_mb:.1f} МБ)")
    # при желании можно скопировать exe в корень проекта — не делаем, чтобы не плодить копии
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
