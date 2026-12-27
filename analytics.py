# -*- coding: utf-8 -*-
"""ZapTune: анонимная аналитика (opt-in) для улучшения приложения.

Что собирается (только техническая телеметрия):
  * app_start          — версия ZapTune, версия ОС/архитектура, локаль, режим движка, права админа;
  * strategy_applied   — id стратегии/движка, причина применения, оценка;
  * tuning_finished    — итоги автоподбора: сколько проверено/отменено, лучшие id и оценки, топ-5;
  * monitor_degraded   — оценка мониторинга, число/список id провалившихся проверок (без URL);
  * dns_applied        — провайдер DNS, шифрованный ли режим, успех;
  * update_started     — с какой версии на какую обновляемся.

Что НЕ собирается: посещённые сайты и домены, содержимое трафика, пароли, токены, логины,
содержимое файлов, пути пользователя, имена устройств/пользователя. Идентификатор установки —
случайный UUID, хранится только локально и не связан с железом или аккаунтом.

Отправка выполняется ТОЛЬКО после явного согласия пользователя (consent == "on"). Без согласия
события не отправляются и не накапливаются. Пакеты уходят POST-ом JSON на коллектор
(`analytics/collector.py` в репозитории); адрес коллектора задаётся:
  1) переменной окружения ZAPTUNE_ANALYTICS_URL;
  2) полем "endpoint" в data/analytics.json;
  3) настройкой analytics_url (POST /api/settings);
  4) константой DEFAULT_ENDPOINT ниже.
Если адрес не задан — события ждут в локальной очереди и никуда не уходят.
"""
from __future__ import annotations

import copy
import json
import os
import platform
import threading
import time
import urllib.request
import uuid
from pathlib import Path

SCHEMA = 1
DEFAULT_ENDPOINT = ""  # HTTP-коллектор (необязательно), например: "https://analytics.example.org/collect"
# Внешний анонимный приёмник по умолчанию: публичный MQTT-брокер (retained-сообщения).
# События забирает GitHub Actions (.github/workflows/analytics-collect.yml) и складывает в репозиторий
# (ветка main, папка analytics/data) — на ПК пользователя ничего не хранится и не крутится.
DEFAULT_MQTT_HOST = "broker.hivemq.com"
DEFAULT_MQTT_PORT = 8883
DEFAULT_MQTT_TOPIC = "zaptune/analytics/k7m2x9q4v1"
MAX_QUEUE = 300
BATCH_SIZE = 25
FLUSH_INTERVAL = 900.0  # 15 минут
_SENSITIVE_KEYS = ("password", "passwd", "token", "secret", "cookie", "auth", "email", "url", "host",
                   "domain", "path", "file", "login", "user", "ip", "sni")
_MAX_STR = 160


def _clean(value, depth: int = 0):
    """Оставить только безопасные простые значения (без путей/секретов), обрезать длину."""
    if depth > 3:
        return None
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        v = value.replace("\\", "/")
        # похоже на путь или URL — не отправляем
        if "://" in v or (len(v) > 2 and v[1] == ":" and v[2:3] == "/"):
            return None
        return v[:_MAX_STR]
    if isinstance(value, (list, tuple)):
        out = []
        for it in list(value)[:20]:
            c = _clean(it, depth + 1)
            if c is not None:
                out.append(c)
        return out
    if isinstance(value, dict):
        out = {}
        for k, v in list(value.items())[:30]:
            ks = str(k)
            low = ks.lower()
            if any(bad in low for bad in _SENSITIVE_KEYS):
                continue
            c = _clean(v, depth + 1)
            if c is not None:
                out[ks[:60]] = c
        return out
    return None


class AnalyticsManager:
    def __init__(self, data_dir: Path, app_version: str, log_cb=None, simulate: bool = False):
        self.data_dir = Path(data_dir)
        self.app_version = str(app_version or "")
        self.log_cb = log_cb
        self.simulate = simulate
        self.path = self.data_dir / "analytics.json"
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread = None
        self._last_attempt = 0.0
        self.data = self._load()
        self._ensure_install_id()
        self._save()
        self._sync_runtime_props()

    # ---------- persistence ----------
    def _defaults(self) -> dict:
        return {
            "install_id": "",
            "consent": "unknown",      # unknown | on | off
            "endpoint": "",
            "queue": [],
            "sent_events": 0,
            "sent_batches": 0,
            "last_sent": 0.0,
            "last_error": "",
            "first_seen": time.time(),
            "consent_at": 0.0,
            "app_version_first": self.app_version,
        }

    def _load(self) -> dict:
        data = self._defaults()
        try:
            if self.path.is_file():
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    for k in data:
                        if k in raw:
                            data[k] = raw[k]
                    if not isinstance(data.get("queue"), list):
                        data["queue"] = []
                    if data.get("consent") not in ("unknown", "on", "off"):
                        data["consent"] = "unknown"
                    data["sent_events"] = int(data.get("sent_events") or 0)
                    data["sent_batches"] = int(data.get("sent_batches") or 0)
                    data["last_sent"] = float(data.get("last_sent") or 0.0)
        except Exception:
            pass
        return data

    def _save(self):
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(tmp, self.path)
        except Exception:
            pass

    def _ensure_install_id(self):
        if not self.data.get("install_id"):
            self.data["install_id"] = str(uuid.uuid4())

    def _sync_runtime_props(self):
        try:
            self.os_name = f"{platform.system()} {platform.release()}".strip()[:80]
            self.arch = platform.machine()[:20]
        except Exception:
            self.os_name, self.arch = "", ""

    # ---------- configuration ----------
    def endpoint(self) -> str:
        with self._lock:
            ep = os.environ.get("ZAPTUNE_ANALYTICS_URL", "").strip() or str(self.data.get("endpoint") or "").strip()
            return ep or DEFAULT_ENDPOINT

    def mqtt_config(self) -> tuple:
        """(host, port, topic_base, tls) для внешнего MQTT-приёмника."""
        try:
            port = int(os.environ.get("ZAPTUNE_ANALYTICS_MQTT_PORT") or DEFAULT_MQTT_PORT)
        except Exception:
            port = DEFAULT_MQTT_PORT
        host = os.environ.get("ZAPTUNE_ANALYTICS_MQTT_HOST", "").strip() or DEFAULT_MQTT_HOST
        topic = os.environ.get("ZAPTUNE_ANALYTICS_MQTT_TOPIC", "").strip() or str(self.data.get("mqtt_topic") or "").strip() or DEFAULT_MQTT_TOPIC
        return host, port, topic.rstrip("/"), True

    def transport(self) -> tuple:
        """(kind, host) — куда уходят события: http / mqtt / ('', '')."""
        ep = self.endpoint()
        if ep:
            try:
                from urllib.parse import urlsplit
                return "http", (urlsplit(ep).hostname or "")
            except Exception:
                return "http", ""
        host, _port, topic, _tls = self.mqtt_config()
        if host and topic:
            return "mqtt", host
        return "", ""

    def set_endpoint(self, url: str):
        url = str(url or "").strip()[:500]
        with self._lock:
            if url == (self.data.get("endpoint") or ""):
                return
            self.data["endpoint"] = url
            self._save()
            if url and self.data.get("consent") == "on":
                self._wake.set()

    def set_consent(self, choice: str, via: str = "ui") -> tuple:
        choice = str(choice or "").strip().lower()
        if choice in ("on", "yes", "true", "1", "allow", "granted"):
            choice = "on"
        elif choice in ("off", "no", "false", "0", "deny", "denied"):
            choice = "off"
        else:
            return False, "Неизвестный выбор согласия"
        with self._lock:
            old = self.data.get("consent")
            self.data["consent"] = choice
            self.data["consent_at"] = time.time()
            if choice == "off":
                self.data["queue"] = []  # без согласия ничего не храним
            self._save()
        if self.log_cb:
            try:
                self.log_cb("info", "Аналитика: " + ("отправка анонимной статистики разрешена"
                                                    if choice == "on" else "отправка анонимной статистики запрещена"))
            except Exception:
                pass
        if choice == "on" and old != "on":
            self._wake.set()
        return True, ""

    def consent(self) -> str:
        with self._lock:
            return str(self.data.get("consent") or "unknown")

    # ---------- events ----------
    def track(self, name: str, **props) -> bool:
        """Записать событие (только при согласии). Не блокирует и не бросает исключений."""
        try:
            with self._lock:
                if self.data.get("consent") != "on":
                    return False
                clean = _clean(props) or {}
                clean.setdefault("app_version", self.app_version)
                if self.os_name:
                    clean.setdefault("os", self.os_name)
                if self.arch:
                    clean.setdefault("arch", self.arch)
                if self.simulate:
                    clean.setdefault("sim", True)
                ev = {"id": uuid.uuid4().hex, "ts": round(time.time(), 3), "name": str(name)[:60], "props": clean}
                q = self.data["queue"]
                q.append(ev)
                if len(q) > MAX_QUEUE:
                    del q[:len(q) - MAX_QUEUE]
                self._save()
            self._wake.set()
            return True
        except Exception:
            return False

    def _flush_http(self, batch: list, timeout: float) -> tuple:
        payload = {
            "schema": SCHEMA,
            "app": "ZapTune",
            "app_version": self.app_version,
            "install_id": self.data.get("install_id"),
            "sent_at": round(time.time(), 3),
            "events": batch,
        }
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(self.endpoint(), data=body, method="POST", headers={
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": f"ZapTune/{self.app_version}",
        })
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                code = int(getattr(resp, "status", 200) or 200)
                ok = 200 <= code < 300
                return ok, ("" if ok else f"HTTP {code}")
        except Exception as e:  # noqa: BLE001
            return False, (type(e).__name__ + ": " + str(e))[:120]

    def _flush_mqtt(self, batch: list, timeout: float) -> tuple:
        """Опубликовать пачку событий в MQTT-приёмник (retained, QoS 1, TLS). Каждое сообщение ≤ ~1800 Б."""
        try:
            import paho.mqtt.client as mqtt
        except Exception:
            return False, "модуль paho-mqtt не установлен"
        host, port, topic_base, use_tls = self.mqtt_config()
        inst = self.data.get("install_id") or ""
        bid = uuid.uuid4().hex[:12]
        # режем пачку на сообщения по размеру JSON
        chunks = []
        cur = []
        cur_len = 0
        for ev in batch:
            s = len(json.dumps(ev, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
            if cur and cur_len + s > 1600:
                chunks.append(cur)
                cur, cur_len = [], 0
            cur.append(ev)
            cur_len += s + 1
        if cur:
            chunks.append(cur)
        ok = True
        err = ""
        client = None
        try:
            client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="zt-" + uuid.uuid4().hex[:12],
                                 protocol=mqtt.MQTTv311)
            if use_tls:
                client.tls_set()
            client.connect(host, port, keepalive=25)
            client.loop_start()
            per = max(3.0, float(timeout) / max(1, len(chunks)) + 2.0)
            for i, ch in enumerate(chunks):
                payload = {"schema": SCHEMA, "app": "ZapTune", "app_version": self.app_version,
                           "install_id": inst, "sent_at": round(time.time(), 3),
                           "chunk": i + 1, "chunks": len(chunks), "events": ch}
                data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                topic = f"{topic_base}/{inst[:8]}/{bid}-{i}"
                info = client.publish(topic, data, qos=1, retain=True)
                info.wait_for_publish(timeout=per)
                if not info.is_published():
                    ok, err = False, "MQTT: сообщение не опубликовано (таймаут)"
                    break
        except Exception as e:  # noqa: BLE001
            ok, err = False, ("MQTT: " + type(e).__name__ + (": " + str(e) if str(e) else ""))[:110]
        finally:
            if client is not None:
                try:
                    client.loop_stop()
                except Exception:
                    pass
                try:
                    client.disconnect()
                except Exception:
                    pass
        if ok:
            return True, "отправлено событий: " + str(len(batch)) + " (MQTT)"
        return False, err

    def flush(self, force: bool = False, timeout: float = 10.0) -> tuple:
        """Отправить накопленную очередь на коллектор. → (ok, message)."""
        with self._lock:
            if self.data.get("consent") != "on":
                return False, "Отправка аналитики не разрешена"
            kind, _host = self.transport()
            if not kind:
                return False, "Адрес коллектора аналитики не задан"
            q = self.data.get("queue") or []
            if not q:
                return True, "Нечего отправлять"
            if not force and time.time() - float(self.data.get("last_error_at") or 0) < 60.0:
                return False, "Повтор после ошибки — позже"
            batch = copy.deepcopy(q[:BATCH_SIZE])
        if kind == "http":
            ok, err = self._flush_http(batch, timeout)
        else:
            ok, err = self._flush_mqtt(batch, timeout)
        with self._lock:
            if ok:
                ids = {e.get("id") for e in batch}
                self.data["queue"] = [e for e in self.data.get("queue", []) if e.get("id") not in ids]
                self.data["sent_events"] = int(self.data.get("sent_events") or 0) + len(batch)
                self.data["sent_batches"] = int(self.data.get("sent_batches") or 0) + 1
                self.data["last_sent"] = time.time()
                self.data["last_error"] = ""
                self.data["last_error_at"] = 0.0
            else:
                self.data["last_error"] = err
                self.data["last_error_at"] = time.time()
            self._save()
        return ok, (("отправлено событий: " + str(len(batch))) if ok else err)

    def status(self) -> dict:
        with self._lock:
            q = self.data.get("queue") or []
            kind, host = self.transport()
            return {
                "consent": self.data.get("consent") or "unknown",
                "install_id": self.data.get("install_id") or "",
                "endpoint_set": bool(kind),
                "transport": kind,
                "endpoint_host": host,
                "queued": len(q),
                "sent_events": int(self.data.get("sent_events") or 0),
                "sent_batches": int(self.data.get("sent_batches") or 0),
                "last_sent": self.data.get("last_sent") or 0.0,
                "last_error": self.data.get("last_error") or "",
                "preview": [{"name": e.get("name"), "props": e.get("props")} for e in q[-5:]],
            }

    # ---------- background loop ----------
    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="zaptune-analytics")
        self._thread.start()

    def _loop(self):
        # первая попытка через 30 с после старта, далее раз в 15 минут или по пробуждению
        if self._stop.wait(30.0):
            return
        while not self._stop.is_set():
            try:
                if self.consent() == "on" and self.transport()[0]:
                    ok, _ = self.flush(force=False)
                    if ok:
                        pass
            except Exception:
                pass
            self._wake.wait(FLUSH_INTERVAL)
            self._wake.clear()

    def shutdown(self):
        self._stop.set()
        self._wake.set()
        try:
            if self.consent() == "on" and self.transport()[0] and (self.data.get("queue") or []):
                self.flush(force=True, timeout=4.0)
        except Exception:
            pass
        self._save()
