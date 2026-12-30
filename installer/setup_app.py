# -*- coding: utf-8 -*-
"""ZapTune Setup — установщик ZapTune в отдельную папку на диске C: (по умолчанию C:\\ZapTune).

Собирается в один exe скриптом build_installer.py (PyInstaller --onefile --noconsole):
внутри — payload со всем необходимым (ZapTune.exe, Uninstall.exe, flowseal2, warp/sing-box,
presets, README, лицензии). Установщик сам запрашивает права администратора.

Аргументы для тихой/тестовой установки:
  --silent            без окна, с параметрами по умолчанию
  --target DIR        папка установки (по умолчанию C:\\ZapTune)
  --no-elevate        не запрашивать UAC (для тестов)
  --no-shell          не создавать ярлыки/записи реестра (для тестов)
  --no-autostart      не включать автозагрузку Windows
  --no-launch         не запускать ZapTune после установки
  --log FILE          записать журнал установки в файл
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
import ctypes
from pathlib import Path

try:
    from _version import VERSION
except Exception:  # pragma: no cover
    VERSION = "1.2.0"

APP_NAME = "ZapTune"
DEFAULT_TARGET = r"C:\ZapTune"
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


def payload_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent)) / "payload"
    here = Path(__file__).resolve().parent
    for cand in (here.parent / "build_payload", here / "payload"):
        if cand.is_dir():
            return cand
    return here.parent / "build_payload"


def parse_args(argv=None) -> dict:
    opts = {"silent": False, "target": DEFAULT_TARGET, "elevate": True, "shell": True,
            "autostart": True, "launch": True, "log": "", "desktop": True, "startmenu": True}
    argv = list(sys.argv[1:] if argv is None else argv)
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--silent":
            opts["silent"] = True
        elif a == "--no-elevate":
            opts["elevate"] = False
        elif a == "--no-shell":
            opts["shell"] = False
        elif a == "--no-autostart":
            opts["autostart"] = False
        elif a == "--no-launch":
            opts["launch"] = False
        elif a == "--target" and i + 1 < len(argv):
            i += 1
            opts["target"] = argv[i]
        elif a == "--log" and i + 1 < len(argv):
            i += 1
            opts["log"] = argv[i]
        i += 1
    return opts


def elevate(argv):
    """Перезапуск установщика с правами администратора (UAC)."""
    if getattr(sys, "frozen", False):
        exe = str(Path(sys.executable).resolve())
        params = subprocess.list2cmdline(argv)
    else:
        exe = str(Path(sys.executable).resolve())
        params = subprocess.list2cmdline([str(Path(__file__).resolve())] + argv)
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
        return rc > 32
    except Exception:
        return False


def _kill_old(target: Path, log):
    """Останавливает работающий ZapTune (из этой папки), чтобы можно было обновить файлы."""
    port_file = target / "data" / "port.txt"
    port = None
    try:
        if port_file.is_file():
            port = int(port_file.read_text(encoding="utf-8").strip())
    except Exception:
        port = None
    # Останавливаем только экземпляр, установленный в эту же папку: его порт записан в data\port.txt.
    # (Без port.txt не трогаем чужой ZapTune на 8787 — просто добиваем процессы из target ниже.)
    ports = [port] if port else []
    for p in ports:
        try:
            import urllib.request
            req = urllib.request.Request(f"http://127.0.0.1:{p}/api/ping", headers={"User-Agent": "ZapTuneSetup"})
            with urllib.request.urlopen(req, timeout=1.2) as r:
                if APP_NAME.encode() in r.read():
                    req2 = urllib.request.Request(f"http://127.0.0.1:{p}/api/shutdown", data=b"{}",
                                                  headers={"Content-Type": "application/json"}, method="POST")
                    urllib.request.urlopen(req2, timeout=5).read()
                    log(f"Остановлен работающий ZapTune на порту {p}")
                    time.sleep(2.5)
        except Exception:
            pass
    # добиваем процессы, запущенные именно из целевой папки
    tgt = str(target).replace("'", "''").lower()
    ps = ("$t='%s'; Get-Process -Name ZapTune -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.ToLower().StartsWith($t) } | "
          "ForEach-Object { try { $_.Kill() } catch {} }" % tgt)
    _run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps], timeout=20)
    # драйвер Monkey (Monkey64.sys) и сервисы/процессы из целевой папки держат файлы runtime\zapret\exe
    # (Monkey64.sys, WinDivert.dll, winws2.exe) — без их остановки копирование падает с «Отказано в доступе»,
    # установщик завершается с ошибкой и не запускает ZapTune
    ps_svc = ("$t='%s'; "
              "Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.PathName -and $_.PathName.ToLower().Contains($t) } | ForEach-Object { try { Stop-Service -Name $_.Name -Force -ErrorAction SilentlyContinue } catch {}; try { & sc.exe stop $_.Name | Out-Null } catch {} }; "
              "Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.PathName -and $_.PathName.ToLower().Contains($t) } | ForEach-Object { try { Stop-Service -Name $_.Name -Force -ErrorAction SilentlyContinue } catch {}; try { & sc.exe stop $_.Name | Out-Null } catch {} }; "
              "Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.ToLower().StartsWith($t) } | ForEach-Object { try { $_.Kill() } catch {} }"
              % tgt)
    _run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps_svc], timeout=30)
    # ждём, пока отпустят ключевые файлы (драйвер Monkey, WinDivert.dll, winws2.exe, сам exe)
    for rel_fn in ("runtime\\zapret\\exe\\Monkey64.sys", "runtime\\zapret\\exe\\WinDivert.dll",
                   "runtime\\zapret\\exe\\winws2.exe", "ZapTune.exe", "_internal\\python311.dll"):
        fp = target / rel_fn
        if not fp.is_file():
            continue
        for _ in range(40):
            try:
                with open(fp, "r+b"):
                    pass
                break
            except Exception:
                time.sleep(0.25)
    # ждём, пока старый экземпляр реально отпустит порт (иначе новый решит, что ZapTune уже запущен)
    if port:
        import socket as _sock
        for _ in range(40):
            busy = False
            try:
                _s = _sock.socket(_sock.AF_INET, _sock.SOCK_STREAM)
                _s.settimeout(0.25)
                try:
                    _s.connect(("127.0.0.1", int(port)))
                    busy = True
                except Exception:
                    busy = False
                finally:
                    try:
                        _s.close()
                    except Exception:
                        pass
            except Exception:
                busy = False
            if not busy:
                break
            time.sleep(0.25)
    time.sleep(0.5)


def desktop_dir() -> Path:
    """Реальный путь рабочего стола (учитывает перенос папки в OneDrive)."""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
            val, _ = winreg.QueryValueEx(k, "Desktop")
            if val:
                p = Path(os.path.expandvars(str(val)))
                if p.is_dir():
                    return p
    except Exception:
        pass
    up = Path(os.environ.get("USERPROFILE", "")) / "Desktop"
    if up.is_dir():
        return up
    od = Path(os.environ.get("OneDrive") or (Path(os.environ.get("USERPROFILE", "")) / "OneDrive")) / "Desktop"
    if od.is_dir():
        return od
    return up


def _make_shortcut(lnk: Path, target: Path, arguments: str, workdir: Path, icon: Path, description: str) -> bool:
    lnk.parent.mkdir(parents=True, exist_ok=True)
    ps = (
        "$ws = New-Object -ComObject WScript.Shell; "
        "$s = $ws.CreateShortcut('%s'); "
        "$s.TargetPath = '%s'; $s.Arguments = '%s'; $s.WorkingDirectory = '%s'; "
        "$s.IconLocation = '%s,0'; $s.Description = '%s'; $s.Save()"
        % (str(lnk).replace("'", "''"), str(target).replace("'", "''"), arguments.replace("'", "''"),
           str(workdir).replace("'", "''"), str(icon).replace("'", "''"), description.replace("'", "''"))
    )
    rc, out = _run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", ps], timeout=25)
    return rc == 0 and lnk.exists()


def _write_registry(target: Path, size_kb: int, log) -> bool:
    try:
        import winreg
        key = winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, UNINSTALL_KEY)
        uninstall = str(target / "Uninstall.exe")
        values = {
            "DisplayName": (APP_NAME, winreg.REG_SZ),
            "DisplayVersion": (VERSION, winreg.REG_SZ),
            "Publisher": ("ZapTune", winreg.REG_SZ),
            "InstallLocation": (str(target), winreg.REG_SZ),
            "DisplayIcon": (str(target / "icon.ico"), winreg.REG_SZ),
            "UninstallString": (f'"{uninstall}"', winreg.REG_SZ),
            "QuietUninstallString": (f'"{uninstall}" --silent --yes', winreg.REG_SZ),
            "NoModify": (1, winreg.REG_DWORD),
            "NoRepair": (1, winreg.REG_DWORD),
            "EstimatedSize": (int(size_kb), winreg.REG_DWORD),
        }
        for name, (val, typ) in values.items():
            winreg.SetValueEx(key, name, 0, typ, val)
        winreg.CloseKey(key)
        return True
    except Exception as e:  # noqa: BLE001
        log(f"Предупреждение: не удалось записать запись об удалении в реестр: {e}")
        return False


def do_install(target: Path, opts: dict, log) -> tuple:
    """Копирует payload в target, создаёт ярлыки, запись реестра, автозагрузку. Возвращает (ok, message)."""
    payload = payload_dir()
    if not (payload / "ZapTune.exe").is_file():
        return False, f"В установщике не найден payload (ZapTune.exe): {payload}"
    target = Path(os.path.abspath(str(target)))
    if len(target.parts) <= 1 or target == Path(target.anchor):
        return False, "Некорректная папка установки"
    log(f"Установка {APP_NAME} {VERSION} в {target}")
    try:
        target.mkdir(parents=True, exist_ok=True)
    except Exception as e:  # noqa: BLE001
        return False, f"Не удалось создать папку {target}: {e}"
    _kill_old(target, log)
    # копируем файлы (папку data не трогаем при обновлении)
    copied = 0
    total_bytes = 0
    try:
        for root, dirs, files in os.walk(payload):
            rel = Path(root).relative_to(payload)
            dst_dir = target / rel
            dst_dir.mkdir(parents=True, exist_ok=True)
            for fn in files:
                src = Path(root) / fn
                dst = dst_dir / fn
                last_e = None
                for _attempt in range(5):
                    try:
                        shutil.copy2(src, dst)
                        last_e = None
                        break
                    except Exception as e:  # noqa: BLE001
                        last_e = e
                        time.sleep(0.4)
                if last_e is not None:
                    return False, f"Ошибка копирования файлов: {rel / fn}: {last_e}"
                copied += 1
                total_bytes += dst.stat().st_size
    except Exception as e:  # noqa: BLE001
        return False, f"Ошибка копирования файлов: {e}"
    log(f"Скопировано файлов: {copied} ({total_bytes / (1024 * 1024):.1f} МБ)")
    exe = target / "ZapTune.exe"
    icon = target / "icon.ico"
    warnings = []

    # ярлыки
    if opts.get("shell"):
        if opts.get("desktop", True):
            try:
                desk = desktop_dir()
                if _make_shortcut(desk / f"{APP_NAME}.lnk", exe, "", target, icon, "ZapTune"):
                    log("Создан ярлык на рабочем столе")
                else:
                    warnings.append("не удалось создать ярлык на рабочем столе")
            except Exception as e:  # noqa: BLE001
                warnings.append(f"ярлык на рабочем столе: {e}")
        if opts.get("startmenu", True):
            try:
                sm = Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / APP_NAME
                ok1 = _make_shortcut(sm / f"{APP_NAME}.lnk", exe, "", target, icon, "ZapTune")
                _make_shortcut(sm / "Удалить ZapTune.lnk", target / "Uninstall.exe", "", target, icon, "Удалить ZapTune")
                if ok1:
                    log("Созданы ярлыки в меню «Пуск»")
                else:
                    warnings.append("не удалось создать ярлыки в меню «Пуск»")
            except Exception as e:  # noqa: BLE001
                warnings.append(f"ярлыки в меню «Пуск»: {e}")
        # запись в «Установка и удаление программ»
        if _write_registry(target, max(1, total_bytes // 1024), log):
            log("Запись об удалении добавлена в реестр")

    # автозагрузка Windows
    if opts.get("autostart", True):
        rc, out = _run([str(exe), "--install-autostart"], timeout=60)
        if rc == 0:
            log("Автозагрузка при входе в Windows включена")
        else:
            warnings.append("не удалось включить автозагрузку (нужны права администратора)")
            log("Автозагрузка не включена: " + out[:200])
    else:
        _run([str(exe), "--remove-autostart"], timeout=60)

    msg = f"{APP_NAME} {VERSION} установлен в {target}"
    if warnings:
        msg += "\n\nПредупреждения:\n• " + "\n• ".join(warnings)
    log(msg)

    # запуск
    if opts.get("launch", True):
        try:
            log("Запуск ZapTune…")
            _flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            subprocess.Popen([str(exe)], cwd=str(target), creationflags=_flags, close_fds=True,
                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as e:  # noqa: BLE001
            log(f"Не удалось запустить ZapTune: {e}")
    return True, msg


def run_gui(defaults: dict, log_file: str = ""):
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    log_lines = []

    def log(msg):
        log_lines.append(str(msg))
        try:
            if log_view is not None:
                log_view.configure(state="normal")
                log_view.insert("end", str(msg) + "\n")
                log_view.see("end")
                log_view.configure(state="disabled")
                root.update_idletasks()
        except Exception:
            pass

    root = tk.Tk()
    root.title(f"Установка {APP_NAME} {VERSION}")
    root.geometry("640x520")
    root.minsize(600, 480)
    try:
        root.iconbitmap(str(payload_dir() / "icon.ico"))
    except Exception:
        pass
    style = ttk.Style(root)
    try:
        style.theme_use("vista")
    except Exception:
        pass

    frm = ttk.Frame(root, padding=16)
    frm.pack(fill="both", expand=True)
    ttk.Label(frm, text=f"Установка {APP_NAME} {VERSION}", font=("Segoe UI", 15, "bold")).pack(anchor="w")
    ttk.Label(frm, text="Универсальный автоподбор стратегий zapret (winws2), DNS, Telegram-прокси, WARP split tunneling.\n"
                        "Установщик создаст отдельную папку на диске C: со всеми файлами, ярлыки и запись об удалении.",
              wraplength=590, justify="left").pack(anchor="w", pady=(4, 12))

    row = ttk.Frame(frm); row.pack(fill="x", pady=(0, 10))
    ttk.Label(row, text="Папка установки:").pack(anchor="w")
    drow = ttk.Frame(row); drow.pack(fill="x", pady=(3, 0))
    path_var = tk.StringVar(value=defaults.get("target") or DEFAULT_TARGET)
    ttk.Entry(drow, textvariable=path_var).pack(side="left", fill="x", expand=True)
    log_view = None

    def browse():
        d = filedialog.askdirectory(initialdir=path_var.get() or "C:\\", title="Куда установить ZapTune?")
        if d:
            path_var.set(os.path.normpath(d))

    ttk.Button(drow, text="Обзор…", command=browse).pack(side="left", padx=(8, 0))

    v_desk = tk.BooleanVar(value=True)
    v_menu = tk.BooleanVar(value=True)
    v_auto = tk.BooleanVar(value=bool(defaults.get("autostart", True)))
    v_run = tk.BooleanVar(value=bool(defaults.get("launch", True)))
    opts_frame = ttk.LabelFrame(frm, text="Параметры", padding=10)
    opts_frame.pack(fill="x", pady=(0, 10))
    ttk.Checkbutton(opts_frame, text="Создать ярлык на рабочем столе", variable=v_desk).pack(anchor="w")
    ttk.Checkbutton(opts_frame, text="Создать ярлыки в меню «Пуск»", variable=v_menu).pack(anchor="w")
    ttk.Checkbutton(opts_frame, text="Автозагрузка ZapTune при входе в Windows (фоновая работа в трее)", variable=v_auto).pack(anchor="w")
    ttk.Checkbutton(opts_frame, text="Запустить ZapTune после установки", variable=v_run).pack(anchor="w")

    log_view = tk.Text(frm, height=9, state="disabled", font=("Consolas", 9), relief="groove", borderwidth=1)
    log_view.pack(fill="both", expand=True, pady=(0, 10))

    btns = ttk.Frame(frm); btns.pack(fill="x")
    btn_install = ttk.Button(btns, text="Установить")
    btn_cancel = ttk.Button(btns, text="Отмена", command=root.destroy)
    btn_install.pack(side="right")
    btn_cancel.pack(side="right", padx=(0, 8))
    status = ttk.Label(frm, text="")
    status.pack(anchor="w", pady=(8, 0))

    def start_install():
        target = path_var.get().strip().strip('"')
        if not target:
            messagebox.showerror(APP_NAME, "Укажите папку установки")
            return
        opts = {"target": target, "shell": True, "desktop": v_desk.get(), "startmenu": v_menu.get(),
                "autostart": v_auto.get(), "launch": v_run.get()}
        btn_install.configure(state="disabled")
        btn_cancel.configure(state="disabled")
        status.configure(text="Установка…")
        root.update_idletasks()
        ok, msg = do_install(Path(target), opts, log)
        if log_file:
            try:
                Path(log_file).write_text("\n".join(log_lines), encoding="utf-8")
            except Exception:
                pass
        status.configure(text="Готово" if ok else "Ошибка")
        if ok:
            messagebox.showinfo(APP_NAME, msg + "\n\nЗапускать ZapTune можно с рабочего стола или из трея.")
            root.destroy()
        else:
            messagebox.showerror(APP_NAME, msg)
            btn_install.configure(state="normal")
            btn_cancel.configure(state="normal")

    btn_install.configure(command=start_install)
    root.mainloop()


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

    if not is_admin() and opts["elevate"]:
        # UAC: перезапускаем себя с правами администратора
        if elevate(argv):
            return 0
        lines.append("Не удалось получить права администратора")
        write_log()
        return 1

    if opts["silent"] or not opts["elevate"] and not opts["shell"]:
        def log(msg):
            lines.append(str(msg))
        ok, msg = do_install(Path(opts["target"]), opts, log)
        log("RESULT: " + ("OK" if ok else "FAIL: " + str(msg)[:400]))
        write_log()
        return 0 if ok else 1

    def log(msg):
        lines.append(str(msg))

    try:
        run_gui(opts, log_file)
    finally:
        write_log()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
