# -*- coding: utf-8 -*-
"""ZapTune: менеджер локального Telegram MTProto-прокси (WSS-мост Flowseal tg-ws-proxy).

Прокси работает в отдельном потоке внутри процесса ZapTune: asyncio-цикл
поднимает сервер из пакета ``tgws`` (Flowseal/tg-ws-proxy, MIT) и слушает
указанный порт (по умолчанию 1353). Конфигурация хранится в data/tgproxy.json.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import secrets
import socket
import threading
import time
from pathlib import Path

# Пакет tgws тянет за собой httpx/httpcore/h2/cryptography (~15 МБ ОЗУ и ~0.2 с старта).
# Импортируем его лениво — только при реальном запуске прокси, а не при старте ZapTune.
_proxy_mod = None
_proxy_config = None
_get_link_host = None
_IMPORT_ERROR = ""
_IMPORT_TRIED = False


def _ensure_tgws() -> bool:
    global _proxy_mod, _proxy_config, _get_link_host, _IMPORT_ERROR, _IMPORT_TRIED
    if _IMPORT_TRIED:
        return _proxy_mod is not None and _proxy_config is not None
    _IMPORT_TRIED = True
    try:  # пакет лежит рядом (zapret-tuner/tgws)
        from tgws import tg_ws_proxy as _pm
        from tgws.config import proxy_config as _pc
        from tgws.utils import get_link_host as _gl
        _proxy_mod, _proxy_config, _get_link_host = _pm, _pc, _gl
        _IMPORT_ERROR = ""
    except Exception as _e:  # pragma: no cover
        _IMPORT_ERROR = f"{type(_e).__name__}: {_e}"
    return _proxy_mod is not None and _proxy_config is not None

DEFAULT_DC = ["2:149.154.167.220", "4:149.154.167.220"]
_HOSTS = ("127.0.0.1", "0.0.0.0")
_SECRET_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")


def new_secret() -> str:
    return secrets.token_hex(16)


def default_config() -> dict:
    return {
        "auto_start": True,
        "port": 1353,
        "host": "127.0.0.1",
        "secret": new_secret(),
        "pool_size": 4,
        "buffer_kb": 256,
        "cfproxy": True,
        "h2": True,
        "fake_tls_domain": "",
    }


def _port_in_use(host: str, port: int) -> bool:
    """Проверка занятости порта без SO_REUSEADDR (на Windows это надёжно)."""
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    try:
        s.bind((host, port))
        return False
    except OSError:
        return True
    finally:
        try:
            s.close()
        except Exception:
            pass


class TgProxyManager:
    def __init__(self, data_dir: Path, log_cb=None, simulate: bool = False):
        self.data_dir = Path(data_dir)
        self.cfg_path = self.data_dir / "tgproxy.json"
        self.log_path = self.data_dir / "tg_proxy.log"
        self.log_cb = log_cb or (lambda level, msg: None)
        self.simulate = simulate
        self.lock = threading.RLock()
        self.cfg = default_config()
        self._load()
        # Секрет и настройки должны сохраняться сразу при первом запуске,
        # иначе при каждом старте генерировался бы новый секрет (и ломалась ссылка).
        self._save()
        self.link = self._compute_link()
        self.running = False
        self.starting = False
        self.error = ""
        self.started_at = None
        self.pid = None
        self.link = ""
        self._thread = None
        self._stop_thread = threading.Event()
        self._handler = None
        self._logger = None
        self._last_log_check = 0.0
        self._busy_cache = (0.0, None, False)

    # ---------- persistence ----------
    def _load(self):
        try:
            if self.cfg_path.is_file():
                data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    base = default_config()
                    for k in base:
                        if k in data:
                            base[k] = data[k]
                    self.cfg = base
        except Exception:
            pass
        if not _SECRET_RE.match(str(self.cfg.get("secret") or "")):
            self.cfg["secret"] = new_secret()

    def _save(self):
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.cfg_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.cfg, ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(tmp, self.cfg_path)
        except Exception:
            pass

    # ---------- helpers ----------
    def _compute_link(self) -> str:
        host = str(self.cfg.get("host") or "127.0.0.1")
        link_host = host
        if host == "0.0.0.0":
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.connect(("8.8.8.8", 80))
                    link_host = s.getsockname()[0]
            except OSError:
                link_host = "127.0.0.1"
        if not link_host:
            link_host = "127.0.0.1"
        port = int(self.cfg.get("port") or 1353)
        secret = str(self.cfg.get("secret") or "")
        ftls = str(self.cfg.get("fake_tls_domain") or "").strip()
        if ftls:
            sec = "ee" + secret + ftls.encode("ascii").hex()
        else:
            sec = "dd" + secret
        return f"tg://proxy?server={link_host}&port={port}&secret={sec}"

    def _connect_host(self) -> str:
        host = str(self.cfg.get("host") or "127.0.0.1")
        return "127.0.0.1" if host in ("0.0.0.0", "::", "") else host

    def log_tail(self, n: int = 80) -> list:
        try:
            if not self.log_path.is_file():
                return []
            with open(self.log_path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 48000))
                raw = f.read().decode("utf-8", "replace")
            lines = [ln.rstrip() for ln in raw.splitlines() if ln.strip()]
            return lines[-n:]
        except Exception:
            return []

    # ---------- logging ----------
    def _attach_logging(self):
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            logger = logging.getLogger("tg-mtproto-proxy")
            logger.setLevel(logging.INFO)
            logger.propagate = False
            # убрать старые обработчики, которые могли остаться
            for h in list(logger.handlers):
                try:
                    logger.removeHandler(h)
                    h.close()
                except Exception:
                    pass
            fh = logging.FileHandler(self.log_path, mode="a", encoding="utf-8")
            fh.setFormatter(logging.Formatter("%(asctime)s  %(levelname)-5s  %(message)s", "%Y-%m-%d %H:%M:%S"))
            fh.setLevel(logging.INFO)
            logger.addHandler(fh)
            self._logger = logger
            self._handler = fh
            for noisy in ("asyncio", "httpx", "httpcore"):
                logging.getLogger(noisy).setLevel(logging.WARNING)
        except Exception:
            self._logger = None
            self._handler = None

    def _detach_logging(self):
        try:
            if self._logger is not None and self._handler is not None:
                self._logger.removeHandler(self._handler)
                self._handler.close()
        except Exception:
            pass
        self._handler = None
        self._logger = None

    # ---------- config ----------
    def update_config(self, patch: dict):
        if not isinstance(patch, dict):
            return False, "Некорректные данные"
        with self.lock:
            cfg = dict(self.cfg)
            if "port" in patch:
                try:
                    port = int(patch["port"])
                except Exception:
                    return False, "Порт должен быть числом"
                if not (1024 <= port <= 65535):
                    return False, "Порт должен быть в диапазоне 1024–65535"
                cfg["port"] = port
            if "host" in patch:
                host = str(patch["host"] or "127.0.0.1")
                if host not in _HOSTS:
                    return False, "Допустимые адреса прослушивания: 127.0.0.1 или 0.0.0.0"
                cfg["host"] = host
            if "secret" in patch:
                sec = str(patch["secret"] or "").strip()
                if sec and not _SECRET_RE.match(sec):
                    return False, "Секрет должен состоять из 32 шестнадцатеричных символов"
                cfg["secret"] = sec.lower() if sec else new_secret()
            if "pool_size" in patch:
                try:
                    cfg["pool_size"] = max(0, min(16, int(patch["pool_size"])))
                except Exception:
                    return False, "Некорректный размер пула"
            if "buffer_kb" in patch:
                try:
                    cfg["buffer_kb"] = max(16, min(1024, int(patch["buffer_kb"])))
                except Exception:
                    return False, "Некорректный размер буфера"
            for flag in ("auto_start", "cfproxy", "h2"):
                if flag in patch:
                    cfg[flag] = bool(patch[flag])
            if "fake_tls_domain" in patch:
                dom = str(patch["fake_tls_domain"] or "").strip().lower()
                if dom and (len(dom) > 253 or not _DOMAIN_RE.match(dom)):
                    return False, "Некорректный домен для Fake TLS"
                cfg["fake_tls_domain"] = dom
            changed_runtime = any(cfg.get(k) != self.cfg.get(k) for k in ("port", "host", "pool_size", "buffer_kb", "cfproxy", "h2", "fake_tls_domain"))
            self.cfg = cfg
            self._save()
            self.link = self._compute_link()
            running = self.running
        if changed_runtime and running:
            return True, "Настройки сохранены — перезапустите прокси, чтобы применить изменения"
        return True, ""

    def regenerate_secret(self):
        with self.lock:
            self.cfg["secret"] = new_secret()
            self._save()
            self.link = self._compute_link()
            running = self.running
        return True, ("Новый секрет сохранён — перезапустите прокси" if running else "")

    # ---------- lifecycle ----------
    def _apply_runtime_config(self):
        cfg = self.cfg
        _proxy_config.port = int(cfg["port"])
        _proxy_config.host = str(cfg["host"])
        _proxy_config.secret = str(cfg["secret"])
        _proxy_config.dc_redirects = {2: "149.154.167.220", 4: "149.154.167.220"}
        _proxy_config.buffer_size = int(cfg.get("buffer_kb") or 256) * 1024
        _proxy_config.pool_size = int(cfg.get("pool_size") or 4)
        _proxy_config.fallback_cfproxy = bool(cfg.get("cfproxy", True))
        _proxy_config.cfproxy_user_domains = []
        _proxy_config.cfproxy_worker_domains = []
        _proxy_config.cfproxy_h2_media = bool(cfg.get("h2", True))
        _proxy_config.disable_secure = False
        _proxy_config.fake_tls_domain = str(cfg.get("fake_tls_domain") or "")
        _proxy_config.proxy_protocol = False
        _proxy_config.force_test_dc = False

    def _runner(self):
        thread_ev = self._stop_thread
        try:
            async def _main():
                ev = asyncio.Event()

                async def _watch():
                    while not thread_ev.is_set():
                        await asyncio.sleep(0.15)
                    ev.set()

                watcher = asyncio.create_task(_watch())
                try:
                    await _proxy_mod._run(ev)  # noqa: SLF001
                finally:
                    watcher.cancel()
                    try:
                        await watcher
                    except Exception:
                        pass

            asyncio.run(_main())
            self._thread_exc = None
        except Exception as e:  # noqa: BLE001
            self._thread_exc = f"{type(e).__name__}: {e}"
            try:
                if self._logger:
                    self._logger.error("Прокси остановлен с ошибкой: %s", self._thread_exc)
            except Exception:
                pass
        finally:
            self.running = False
            self.starting = False
            self.pid = None

    def start(self, reason: str = "manual"):
        with self.lock:
            if self.running or self.starting:
                return True, ""
            if not _ensure_tgws():
                self.error = "Модуль Telegram-прокси недоступен: " + (_IMPORT_ERROR or "не найден")
                return False, self.error
            if self.simulate:
                self.running = True
                self.starting = False
                self.error = ""
                self.started_at = time.time()
                self.link = self._compute_link()
                self.log_cb("info", "Telegram-прокси запущен (симуляция)")
                return True, ""
            host = str(self.cfg["host"])
            port = int(self.cfg["port"])
            if _port_in_use(host, port):
                self.error = (f"Порт {port} уже занят — возможно, его использует другая программа "
                              f"или другой прокси. Закройте её или выберите другой порт.")
                self.log_cb("warn", "Telegram-прокси не запущен: " + self.error)
                return False, self.error
            self._attach_logging()
            self._apply_runtime_config()
            self._stop_thread = threading.Event()
            self._thread_exc = None
            self.error = ""
            self.starting = True
            self.started_at = time.time()
            self.link = self._compute_link()
            self._thread = threading.Thread(target=self._runner, name="zaptune-tgproxy", daemon=True)
            self._thread.start()
        # ждём, пока сервер начнёт принимать соединения
        deadline = time.time() + 4.0
        ok = False
        while time.time() < deadline:
            if self._thread_exc:
                self.error = "Не удалось запустить прокси: " + self._thread_exc
                break
            try:
                with socket.create_connection((self._connect_host(), port), timeout=0.25):
                    ok = True
                    break
            except Exception:
                time.sleep(0.1)
        with self.lock:
            self.starting = False
            if ok:
                self.running = True
                self.started_at = time.time()
                self.pid = self._thread.ident if self._thread else None
                msg = ("Telegram-прокси запущен" + (" (автозапуск)" if reason == "auto" else "")
                       + f" на {host}:{port}")
                self.log_cb("ok", msg)
                return True, ""
            if not self.error:
                self.error = "Прокси не начал принимать соединения (см. журнал tg_proxy.log)"
            self.running = False
            self._stop_thread.set()
            self._detach_logging()
            return False, self.error

    def stop(self, reason: str = "manual"):
        with self.lock:
            if self.simulate:
                was = self.running
                self.running = False
                self.started_at = None
                self.pid = None
                if was:
                    self.log_cb("info", "Telegram-прокси остановлен (симуляция)")
                return True, ""
            thread = self._thread
            was = self.running or self.starting or (thread is not None and thread.is_alive())
            self._stop_thread.set()
        if thread is not None and thread.is_alive():
            thread.join(timeout=6.0)
        with self.lock:
            self._thread = None
            self.running = False
            self.starting = False
            self.pid = None
            self.started_at = None
            self._detach_logging()
        if was:
            self.log_cb("info", "Telegram-прокси остановлен")
        return True, ""

    def ensure_started(self):
        """Запустить прокси, если в конфиге включён автозапуск (например, после закрытия офиц. GUI)."""
        with self.lock:
            enabled = bool(self.cfg.get("auto_start"))
            running = self.running or self.starting
        if enabled and not running:
            return self.start(reason="auto")
        return True, ""

    # ---------- snapshot ----------
    def snapshot(self) -> dict:
        with self.lock:
            cfg = dict(self.cfg)
            running = bool(self.running)
            starting = bool(self.starting)
            link = self.link or self._compute_link()
            error = self.error
            started_at = self.started_at
        now = time.time()
        host = str(cfg.get("host") or "127.0.0.1")
        port = int(cfg.get("port") or 1353)
        if self.simulate or running or starting:
            port_busy = False
        else:
            ck, ckey, cval = self._busy_cache
            if ckey == (host, port) and now - ck < 3.0:
                port_busy = cval
            else:
                port_busy = _port_in_use(host, port)
                self._busy_cache = (now, (host, port), port_busy)
        return {
            "available": _proxy_mod is not None,
            "running": running,
            "starting": starting,
            "error": "" if running else error,
            "started_at": started_at,
            "uptime": round(now - started_at, 1) if (running and started_at) else None,
            "link": link,
            "link_host": (_get_link_host(cfg.get("host") or "127.0.0.1") if _get_link_host else "127.0.0.1") or "127.0.0.1",
            "config": cfg,
            "port_busy": port_busy,
            "log_tail": self.log_tail(60),
            "engine": "Flowseal tg-ws-proxy" + ("" if _proxy_mod else " (недоступен)"),
        }
