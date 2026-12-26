# -*- coding: utf-8 -*-
"""Uninstall.exe — удаление ZapTune (C:\\ZapTune).

Останавливает ZapTune (winws2, Telegram-прокси, WARP, DoH-DNS с восстановлением прежних DNS),
удаляет задачу автозагрузки, ярлыки, запись реестра, данные и папку установки.
Собирается из этого файла в dist\\Uninstall.exe скриптом build_installer.py.
"""
from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

try:
    from _version import VERSION
except Exception:  # pragma: no cover
    VERSION = "1.2.0"

APP_NAME = "ZapTune"
TASK_NAME = "ZapTune Autostart"
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\ZapTune"
_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _decode(raw: bytes) -> str:
    for enc in ("utf-8", "oem", "cp1251"):
        try:
            return raw.decode(enc).strip()
        except Exception:
            continue
    return raw.decode("utf-8", "replace").strip()


def _run(args, timeout: int = 30):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
                           creationflags=_CREATE_NO_WINDOW)
        return p.returncode, _decode(p.stdout or b"")
    except Exception as e:  # noqa: BLE001
        return 1, f"{type(e).__name__}: {e}"


def parse_args(argv=None) -> dict:
    opts = {"silent": False, "yes": False, "elevate": True, "shell": True, "target": "",
            "cleanup_dir": "", "log": ""}
    argv = list(sys.argv[1:] if argv is None else argv)
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--silent":
            opts["silent"] = True
        elif a == "--yes":
            opts["yes"] = True
        elif a == "--no-elevate":
            opts["elevate"] = False
        elif a == "--no-shell":
            opts["shell"] = False
        elif a == "--target" and i + 1 < len(argv):
            i += 1; opts["target"] = argv[i]
        elif a == "--cleanup-dir" and i + 1 < len(argv):
            i += 1; opts["cleanup_dir"] = argv[i]
        elif a == "--log" and i + 1 < len(argv):
            i += 1; opts["log"] = argv[i]
        i += 1
    return opts


def elevate(argv) -> bool:
    try:
        if getattr(sys, "frozen", False):
            exe = str(Path(sys.executable).resolve())
            params = subprocess.list2cmdline(argv)
        else:
            exe = str(Path(sys.executable).resolve())
            params = subprocess.list2cmdline([str(Path(__file__).resolve())] + argv)
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        return rc > 32
    except Exception:
        return False


def _stop_app(inst: Path, log):
    port_file = inst / "data" / "port.txt"
    ports = []
    try:
        if port_file.is_file():
            ports.append(int(port_file.read_text(encoding="utf-8").strip()))
    except Exception:
        pass
    for p in dict.fromkeys(ports):
        try:
            req = urllib.request.Request(f"http://127.0.0.1:{p}/api/ping", headers={"User-Agent": "ZapTuneUninstall"})
            with urllib.request.urlopen(req, timeout=1.2) as r:
                if APP_NAME.encode() in r.read():
                    req2 = urllib.request.Request(f"http://127.0.0.1:{p}/api/shutdown", data=b"{}",
                                                  headers={"Content-Type": "application/json"}, method="POST")
                    urllib.request.urlopen(req2, timeout=5).read()
                    log(f"Остановлен ZapTune на порту {p} (winws2, прокси, WARP, DNS)")
                    time.sleep(2.5)
        except Exception:
            pass
    tgt = str(inst).replace("'", "''").lower()
    ps = ("$t='%s'; Get-Process -Name ZapTune -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.ToLower().StartsWith($t) } | "
          "ForEach-Object { try { $_.Kill() } catch {} }" % tgt)
    _run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps], timeout=20)
    time.sleep(0.4)


def _desktop_dirs() -> list:
    out = []
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
            val, _ = winreg.QueryValueEx(k, "Desktop")
            if val:
                out.append(Path(os.path.expandvars(str(val))))
    except Exception:
        pass
    up = os.environ.get("USERPROFILE", "")
    out += [Path(up) / "Desktop", Path(up) / "OneDrive" / "Desktop", Path(os.path.expandvars(r"%PUBLIC%\Desktop"))]
    seen, uniq = set(), []
    for p in out:
        key = str(p).lower()
        if str(p) and p.is_absolute() and key not in seen:
            seen.add(key)
            uniq.append(p)
    return uniq


def _remove_shortcuts(log):
    for desk_dir in _desktop_dirs():
        try:
            desk = desk_dir / f"{APP_NAME}.lnk"
            if desk.exists():
                desk.unlink()
                log("Удалён ярлык с рабочего стола")
        except Exception:
            pass
    try:
        sm = Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / APP_NAME
        if sm.is_dir():
            shutil.rmtree(sm, ignore_errors=True)
            log("Удалены ярлыки из меню «Пуск»")
    except Exception:
        pass


def _remove_registry(log):
    try:
        import winreg
        winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY)
        log("Удалена запись из «Установка и удаление программ»")
    except FileNotFoundError:
        pass
    except Exception as e:  # noqa: BLE001
        log(f"Предупреждение: реестр: {e}")


def _remove_task(log):
    rc, out = _run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"], timeout=25)
    if rc == 0:
        log("Удалена задача автозагрузки «ZapTune Autostart»")


def do_uninstall(inst: Path, opts: dict, log) -> bool:
    log(f"Удаление {APP_NAME} из {inst}")
    _stop_app(inst, log)
    if opts.get("shell"):
        _remove_task(log)
        _remove_shortcuts(log)
        _remove_registry(log)
    # удаление папки: если запущены изнутри неё (обычный случай для Uninstall.exe) —
    # копируем себя во временную папку и дочищаем оттуда
    if getattr(sys, "frozen", False) and not opts.get("cleanup_dir"):
        tmp = Path(tempfile.gettempdir()) / f"ZapTuneUninstall_{os.getpid()}.exe"
        try:
            shutil.copy2(Path(sys.executable).resolve(), tmp)
            subprocess.Popen([str(tmp), "--cleanup-dir", str(inst), "--silent", "--yes", "--no-shell", "--no-elevate"],
                             creationflags=_CREATE_NO_WINDOW)
            log("Файлы будут удалены через мгновение…")
            return True
        except Exception as e:  # noqa: BLE001
            log(f"Не удалось подготовить полное удаление папки: {e}")
            return False
    # режим дочистки (из временной копии) или тестовый запуск не из папки установки
    time.sleep(1.0)
    ok = True
    for attempt in range(8):
        try:
            if Path(inst).exists():
                shutil.rmtree(inst)
            break
        except Exception as e:  # noqa: BLE001
            if attempt == 7:
                ok = False
                log(f"Не удалось удалить папку {inst}: {e}")
            time.sleep(0.5)
    if ok:
        log(f"Папка {inst} удалена")
    if opts.get("cleanup_dir"):
        # самоудаление временной копии (через 2 с, когда процесс уже завершится)
        me = str(Path(sys.executable).resolve()).replace("'", "''")
        try:
            ps = f"Start-Sleep -Seconds 2; Remove-Item -LiteralPath '{me}' -Force -ErrorAction SilentlyContinue"
            subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps],
                             creationflags=_CREATE_NO_WINDOW)
        except Exception:
            pass
    return ok


def main() -> int:
    opts = parse_args()
    argv = sys.argv[1:]
    log_file = opts.get("log") or ""
    lines = []

    def write_log():
        if not log_file:
            return
        try:
            Path(log_file).parent.mkdir(parents=True, exist_ok=True)
            Path(log_file).write_text("\n".join(lines), encoding="utf-8")
        except Exception:
            pass

    def log(msg):
        lines.append(str(msg))

    # режим дочистки из временной копии — без UAC и диалогов
    if opts.get("cleanup_dir"):
        ok = do_uninstall(Path(opts["cleanup_dir"]), opts, log)
        write_log()
        return 0 if ok else 1

    if not is_admin() and opts["elevate"]:
        if elevate(argv):
            return 0
        lines.append("Не удалось получить права администратора")
        write_log()
        return 1

    if opts["target"]:
        inst = Path(opts["target"]).resolve()
    elif getattr(sys, "frozen", False):
        inst = Path(sys.executable).resolve().parent
    else:
        inst = Path(__file__).resolve().parent.parent

    silent = opts["silent"] or not opts["elevate"] and not opts["shell"] and not opts["target"]
    if not opts["yes"] and not silent:
        try:
            import tkinter as tk
            from tkinter import messagebox
            root = tk.Tk()
            root.withdraw()
            want = messagebox.askyesno(
                f"Удаление {APP_NAME}",
                f"Удалить {APP_NAME} из папки\n{inst}?\n\n"
                "Будут остановлены winws2, Telegram-прокси и WARP, восстановлены прежние DNS (если включён DoH), "
                "удалены задача автозагрузки, ярлыки, настройки и логи.")
            if not want:
                root.destroy()
                return 0
            root.destroy()
        except Exception:
            pass

    ok = do_uninstall(inst, opts, log)
    log("RESULT: " + ("OK" if ok else "FAIL"))
    write_log()

    if not silent:
        try:
            import tkinter as tk
            from tkinter import messagebox
            root = tk.Tk()
            root.withdraw()
            if ok:
                messagebox.showinfo(APP_NAME, f"{APP_NAME} удалён.")
            else:
                messagebox.showwarning(APP_NAME, f"Удаление завершено с ошибками (см. {log_file or 'журнал'}).")
            root.destroy()
        except Exception:
            pass
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
