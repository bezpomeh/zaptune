# -*- coding: utf-8 -*-
"""ZapTune: локальный веб-сервер (stdlib only) + API для движка."""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from engine import APP_VERSION, APP_DIR, DATA_DIR, DEFAULT_ZAPRET_DIR, FROZEN, ICON_PATH, STATIC_DIR, Engine

APP_NAME = "ZapTune"
LOG_FILE = DATA_DIR / "server.log"
VERSION = APP_VERSION


def log_msg(msg: str):
    """Печать в консоль (если есть) и в data/server.log для фонового/EXE-режима."""
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
    try:
        if sys.stdout is not None:
            print(line, flush=True)
    except Exception:
        pass
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        if LOG_FILE.is_file() and LOG_FILE.stat().st_size > 512 * 1024:
            LOG_FILE.write_text("", encoding="utf-8")
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass


class AppState:
    engine: Engine | None = None
    server: ThreadingHTTPServer | None = None
    tray = None
    desktop = None
    url = ""
    browser_mode = False
    shutting_down = False
    _stop_evt = threading.Event()


def show_main_window():
    """Показать окно приложения (из трея или при повторном запуске exe)."""
    d = AppState.desktop
    if d is not None and getattr(d, "available", False):
        try:
            if d.show():
                return
        except Exception:
            pass
    if AppState.url:
        open_window(AppState.url, app_mode=not AppState.browser_mode)


def do_shutdown(quiet: bool = False):
    """Аккуратно останавливает движок (winws2, прокси, WARP, DNS), трей, окно и HTTP-сервер."""
    if AppState.shutting_down:
        return
    AppState.shutting_down = True
    try:
        AppState._stop_evt.set()
    except Exception:
        pass
    time.sleep(0.2)
    try:
        if AppState.engine:
            AppState.engine.shutdown()
    except Exception:
        pass
    try:
        if AppState.tray is not None:
            AppState.tray.stop()
    except Exception:
        pass
    try:
        if AppState.desktop is not None:
            AppState.desktop.close()
    except Exception:
        pass
    try:
        if AppState.server:
            AppState.server.shutdown()
    except Exception:
        pass


class Handler(BaseHTTPRequestHandler):
    server_version = "ZapTune/1.3"

    # ---- helpers ----
    def log_message(self, fmt, *args):  # noqa: N802
        return

    def _json(self, obj, code=200):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass

    def _read_json(self) -> dict:
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            n = 0
        if n <= 0:
            return {}
        try:
            raw = self.rfile.read(min(n, 1_000_000))
            obj = json.loads(raw.decode("utf-8"))
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}

    def _serve_static(self, rel: str):
        rel = rel.lstrip("/") or "index.html"
        if ".." in rel or "\\" in rel:
            self._json({"error": "bad path"}, 400)
            return
        target = (STATIC_DIR / rel).resolve()
        try:
            target.relative_to(STATIC_DIR.resolve())
        except Exception:
            self._json({"error": "bad path"}, 400)
            return
        if not target.is_file():
            self._json({"error": "not found"}, 404)
            return
        ctype = "application/octet-stream"
        ext = target.suffix.lower()
        ctype = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".svg": "image/svg+xml",
            ".png": "image/png",
            ".ico": "image/x-icon",
            ".json": "application/json; charset=utf-8",
            ".woff2": "font/woff2",
        }.get(ext, ctype)
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass

    # ---- routes ----
    def do_GET(self):  # noqa: N802
        path = urlsplit(self.path).path
        eng = AppState.engine
        try:
            if path == "/api/ping":
                self._json({"app": APP_NAME, "version": APP_VERSION})
                return
            if path == "/api/state":
                self._json(eng.snapshot())
                return
            if path == "/api/dns":
                eng.dns.refresh()
                self._json(eng.dns.snapshot())
                return
            if path == "/api/analytics":
                self._json(eng.analytics_status())
                return
            if path == "/api/dns/log":
                self._json({"log_tail": eng.dns.dnscrypt_log_tail(80)})
                return
            if path == "/api/warp/processes":
                self._json({"ok": True, "processes": eng.warp.list_processes()})
                return
            if path == "/" or path == "/index.html":
                self._serve_static("index.html")
                return
            if path.startswith("/static/"):
                self._serve_static(path[len("/static/"):])
                return
            if path == "/favicon.ico":
                self._serve_static("favicon.svg")
                return
            self._json({"error": "not found"}, 404)
        except Exception as e:
            try:
                self._json({"error": f"{type(e).__name__}: {e}"}, 500)
            except Exception:
                pass

    def do_POST(self):  # noqa: N802
        path = urlsplit(self.path).path
        eng = AppState.engine
        body = self._read_json()
        try:
            if path == "/api/tune/start":
                ok, err = eng.start_tuning(reason="manual")
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/tune/stop":
                ok, err = eng.stop_tuning()
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/engine/start":
                ok, err = eng.start_engine()
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/engine/stop":
                ok, err = eng.stop_engine()
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/apply":
                cid = str(body.get("id") or "")
                ok, err = eng.apply_candidate(cid, reason="manual")
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/diagnose":
                ok, err = eng.probe_now()
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/settings":
                ok, err = eng.update_settings(body)
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/analytics/consent":
                ok, err = eng.analytics_set_consent(str(body.get("choice") or ""))
                self._json({"ok": ok, "error": err, "status": eng.analytics_status()})
                return
            if path == "/api/analytics/flush":
                ok, err = eng.analytics_flush()
                self._json({"ok": ok, "error": "" if ok else err, "message": err, "status": eng.analytics_status()})
                return
            if path == "/api/kill_official":
                ok, err = eng.kill_official()
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/sim/degrade":
                if not eng.simulate:
                    self._json({"ok": False, "error": "только в режиме симуляции"}, 400)
                    return
                with eng.lock:
                    cur = bool(eng.state["settings"].get("_sim_degrade"))
                    eng.state["settings"]["_sim_degrade"] = not cur
                    eng.state["monitor"]["next_check"] = time.time() + 0.3
                self._json({"ok": True, "degrade": not cur})
                return
            if path == "/api/sim/voice":
                if not eng.simulate:
                    self._json({"ok": False, "error": "только в режиме симуляции"}, 400)
                    return
                with eng.lock:
                    cur = bool(eng.state["settings"].get("_sim_voice_call"))
                    eng.state["settings"]["_sim_voice_call"] = not cur
                self._json({"ok": True, "voice": not cur})
                return
            # ---------------- DNS ----------------
            if path == "/api/dns/refresh":
                ok, err = eng.dns.refresh()
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/dns/apply":
                ok, err = eng.dns.apply_dns(
                    provider=body.get("provider"),
                    custom_servers=body.get("custom_servers"),
                    encrypted=body.get("encrypted"),
                )
                try:
                    if eng.analytics is not None:
                        eng.analytics.track("dns_applied", provider=str(eng.dns.config.get("provider") or ""),
                                            encrypted=bool(eng.dns.config.get("encrypted")), ok=bool(ok))
                except Exception:
                    pass
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/dns/restore":
                ok, err = eng.dns.restore_dns()
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/dns/config":
                ok, err = eng.dns.update_config(body)
                self._json({"ok": ok, "error": err})
                return
            # ---------------- Telegram proxy ----------------
            if path == "/api/tgproxy/start":
                ok, err = eng.tgproxy.start(reason="manual")
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/tgproxy/stop":
                ok, err = eng.tgproxy.stop()
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/tgproxy/config":
                ok, err = eng.tgproxy.update_config(body)
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/tgproxy/secret":
                ok, err = eng.tgproxy.regenerate_secret()
                self._json({"ok": ok, "error": err})
                return
            # ---------------- WARP ----------------
            if path == "/api/warp/config":
                ok, err = eng.warp.update_config(body)
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/warp/connect":
                ok, err = eng.warp.connect_official()
                if ok:
                    eng.on_vpn_changed("vpn")
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/warp/disconnect":
                ok, err = eng.warp.disconnect_official()
                if ok:
                    eng.on_vpn_changed("vpn")
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/warp/split/start":
                ok, err = eng.warp.start_split()
                if ok:
                    eng.on_vpn_changed("vpn")
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/warp/split/stop":
                ok, err = eng.warp.stop_split()
                if ok:
                    eng.on_vpn_changed("vpn")
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/warp/install":
                ok, err = eng.warp.install_components()
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/warp/amnezia/upload":
                ok, err = eng.warp.amnezia_add(str(body.get("name") or "config.conf"), str(body.get("conf") or ""))
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/warp/amnezia/select":
                ok, err = eng.warp.amnezia_select(str(body.get("id") or ""))
                if ok:
                    eng.on_vpn_changed("vpn")
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/warp/amnezia/remove":
                ok, err = eng.warp.amnezia_remove(str(body.get("id") or ""))
                if ok:
                    eng.on_vpn_changed("vpn")
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/warp/check":
                passed, msg = eng.warp.check_endpoint(str(body.get("kind") or "warp"), body.get("id"))
                self._json({"ok": bool(passed), "passed": bool(passed), "message": msg,
                            "error": "" if passed else (msg or "Проверка не пройдена")})
                return
            # ---------------- Обновления ----------------
            if path == "/api/update/check":
                self._json({"ok": True, "result": eng.check_updates()})
                return
            if path == "/api/update/install":
                ok, err = eng.start_self_update()
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/open_update":
                url = str(body.get("url") or "")
                if url.startswith("https://github.com/"):
                    try:
                        webbrowser.open(url)
                    except Exception:
                        pass
                self._json({"ok": True})
                return
            # ---------------- Per-host оркестратор ----------------
            if path == "/api/orch/host/tune":
                ok, err = eng.orch_start_host_tune(str(body.get("host") or ""), int(body.get("port") or 443))
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/orch/host/cancel":
                ok, err = eng.orch_cancel_host_tuning()
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/orch/host/remove":
                ok, err = eng.orch_remove_host(str(body.get("host") or ""))
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/orch/host/check":
                ok, err = eng.orch_check_host(str(body.get("host") or ""))
                self._json({"ok": ok, "error": err})
                return
            if path == "/api/show":
                threading.Thread(target=show_main_window, daemon=True).start()
                self._json({"ok": True})
                return
            # ---------------- Autostart ----------------
            if path == "/api/autostart":
                ok, err = eng.autostart.set_enabled(bool(body.get("enabled")))
                self._json({"ok": ok, "error": err, "status": eng.autostart.status(force=True)})
                return
            if path == "/api/open_logs":
                try:
                    if os.name == "nt":
                        os.startfile(str(DATA_DIR))
                        self._json({"ok": True, "error": ""})
                    else:
                        self._json({"ok": False, "error": "только Windows"})
                except Exception as e:  # noqa: BLE001
                    self._json({"ok": False, "error": str(e)})
                return
            if path == "/api/shutdown":
                self._json({"ok": True})
                threading.Thread(target=do_shutdown, daemon=True).start()
                return
            self._json({"error": "not found"}, 404)
        except Exception as e:
            try:
                self._json({"ok": False, "error": f"{type(e).__name__}: {e}"}, 500)
            except Exception:
                pass

    def _shutdown(self):
        do_shutdown()


def find_free_port(start: int, host: str, tries: int = 25) -> int | None:
    for port in range(start, start + tries):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind((host, port))
            return port
        except OSError:
            continue
        finally:
            try:
                s.close()
            except Exception:
                pass
    return None


def port_is_free(port: int, host: str = "127.0.0.1") -> bool:
    """Быстрая проверка «порт свободен» через bind (без прослушивания)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((host, int(port)))
        return True
    except OSError:
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def existing_instance(port: int, host: str = "127.0.0.1") -> bool:
    # На Windows подключение к закрытому локальному порту ждёт таймаута (~0.6 с),
    # поэтому сначала за 0 мс проверяем, свободен ли порт: если да — слушателя нет.
    if port_is_free(port, host):
        return False
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/ping", timeout=0.6) as r:
            obj = json.loads(r.read().decode("utf-8"))
            return obj.get("app") == APP_NAME
    except Exception:
        return False


def open_window(url: str, app_mode: bool = True):
    if app_mode:
        candidates = [
            Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Microsoft/Edge/Application/msedge.exe",
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Microsoft/Edge/Application/msedge.exe",
            Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Google/Chrome/Application/chrome.exe",
            Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Google/Chrome/Application/chrome.exe",
        ]
        for exe in candidates:
            if exe.is_file():
                try:
                    subprocess.Popen([str(exe), f"--app={url}", "--window-size=1400,900"],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    return
                except Exception:
                    pass
    try:
        webbrowser.open(url)
    except Exception:
        pass


def _stdout_ok() -> bool:
    try:
        return sys.stdout is not None and hasattr(sys.stdout, "write")
    except Exception:
        return False


def main():
    ap = argparse.ArgumentParser(description="ZapTune")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--zapret-dir", default=str(DEFAULT_ZAPRET_DIR))
    ap.add_argument("--simulate", action="store_true", help="режим симуляции (без управления winws2)")
    ap.add_argument("--no-browser", action="store_true", help="не открывать окно приложения")
    ap.add_argument("--no-window", action="store_true", help="запустить только фоновый сервер без окна (для тестов)")
    ap.add_argument("--browser", action="store_true", help="открыть UI в браузере/окне Edge вместо нативного окна")
    ap.add_argument("--no-tray", action="store_true", help="не показывать значок в системном трее")
    ap.add_argument("--autostart", action="store_true",
                    help="фоновый автозапуск при входе в Windows (без окна, с применением сохранённой стратегии)")
    ap.add_argument("--install-autostart", action="store_true", help="создать задачу автозагрузки Windows и выйти")
    ap.add_argument("--remove-autostart", action="store_true", help="удалить задачу автозагрузки Windows и выйти")
    args = ap.parse_args()

    if args.install_autostart or args.remove_autostart:
        from autostart import AutostartManager
        mgr = AutostartManager(log_cb=lambda lvl, msg: log_msg(msg))
        ok, err = mgr.enable() if args.install_autostart else mgr.disable()
        log_msg(("Автозагрузка: " + ("включена" if args.install_autostart else "выключена")) if ok else f"Автозагрузка: ошибка — {err}")
        return 0 if ok else 1

    autostart = args.autostart
    no_window = bool(args.no_window or args.no_browser)
    # подчищаем старые exe, оставшиеся от обновления «на лету» (ZapTune.old.exe)
    if FROZEN:
        try:
            for old_exe in APP_DIR.glob("ZapTune.old*.exe"):
                try:
                    old_exe.unlink()
                except Exception:
                    pass
        except Exception:
            pass
    # после самообновления старый экземпляр может ещё пару секунд держать порт: если идёт установка
    # (update_pending.flag), ждём освобождения порта, а не выходим как «уже запущен»
    upd_flag = DATA_DIR / "update_pending.flag"
    upd_pending = False
    try:
        if upd_flag.is_file():
            upd_pending = (time.time() - upd_flag.stat().st_mtime) < 900.0
    except Exception:
        upd_pending = False
    if upd_pending and existing_instance(args.port, args.host):
        deadline = time.time() + 15.0
        while time.time() < deadline and existing_instance(args.port, args.host):
            time.sleep(0.3)
    try:
        if upd_flag.is_file():
            upd_flag.unlink()
    except Exception:
        pass
    # уже запущенный экземпляр именно на этом порту? Просто показываем его окно.
    if existing_instance(args.port, args.host):
        log_msg(f"{APP_NAME} уже запущен: http://127.0.0.1:{args.port}/")
        if not no_window and not autostart:
            try:
                req = urllib.request.Request(f"http://127.0.0.1:{args.port}/api/show", data=b"{}",
                                             headers={"Content-Type": "application/json"}, method="POST")
                urllib.request.urlopen(req, timeout=2.0).read()
            except Exception:
                open_window(f"http://127.0.0.1:{args.port}/", app_mode=not args.browser)
        return 0

    port = find_free_port(args.port, args.host)
    if port is None:
        log_msg("Не удалось найти свободный порт")
        return 1

    engine = Engine(Path(args.zapret_dir), simulate=args.simulate)
    AppState.engine = engine

    try:
        httpd = ThreadingHTTPServer((args.host, port), Handler)
    except OSError as e:
        log_msg(f"Не удалось запустить сервер: {e}")
        return 1
    httpd.daemon_threads = True
    AppState.server = httpd
    AppState.browser_mode = bool(args.browser)
    AppState.url = f"http://127.0.0.1:{port}/"
    AppState.shutting_down = False
    AppState._stop_evt = threading.Event()
    try:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        (DATA_DIR / "port.txt").write_text(str(port), encoding="utf-8")
    except Exception:
        pass

    engine.start()
    url = AppState.url
    log_msg(f"{APP_NAME} {APP_VERSION}: {url}  (simulate={args.simulate}, autostart={autostart}, "
            f"admin={engine.admin}, frozen={FROZEN}, data={DATA_DIR}, zapret={engine.zapret_dir})")
    if not args.no_tray:
        try:
            from tray import TrayManager
            AppState.tray = TrayManager(
                engine, url,
                open_window_fn=show_main_window,
                on_exit=do_shutdown,
                icon_path=ICON_PATH,
            )
            if not AppState.tray.start():
                log_msg("Трей: значок недоступен — " + (AppState.tray.error or "неизвестная ошибка"))
        except Exception as e:  # noqa: BLE001
            log_msg(f"Трей: не удалось запустить — {e}")
            AppState.tray = None
    want_window = (not no_window) and (not autostart)

    try:
        if args.browser or args.no_window:
            # режим браузера или «только сервер» (тесты): сервер в главном потоке
            if want_window:
                threading.Timer(0.6, lambda: open_window(url, app_mode=not args.browser)).start()
            httpd.serve_forever(poll_interval=0.3)
        else:
            # основной режим: нативное окно-приложение (pywebview / WebView2), сервер в фоне
            srv_thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.3},
                                          daemon=True, name="zaptune-http")
            srv_thread.start()
            desktop = None
            try:
                from desktop import DesktopApp
                has_tray = AppState.tray is not None and getattr(AppState.tray, "available", False)
                desktop = DesktopApp(url, can_hide=lambda: has_tray, log_cb=log_msg,
                                     storage_path=DATA_DIR / "webview")
            except Exception as e:  # noqa: BLE001
                log_msg(f"Окно приложения: {e}")
            AppState.desktop = desktop
            if desktop is not None and desktop.run(hidden=not want_window):
                pass  # окно закрыто штатно (Выход) — завершаем работу
            else:
                AppState.desktop = None
                if desktop is not None and desktop.error:
                    log_msg("Нативное окно недоступно (" + desktop.error + ") — открываю окно браузера")
                if want_window:
                    open_window(url, app_mode=True)
                while not AppState.shutting_down and not AppState._stop_evt.is_set():
                    time.sleep(0.3)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            if AppState.tray is not None:
                AppState.tray.stop()
        except Exception:
            pass
        try:
            if AppState.desktop is not None:
                AppState.desktop.close()
        except Exception:
            pass
        try:
            engine.shutdown()
        except Exception:
            pass
        try:
            httpd.server_close()
        except Exception:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
