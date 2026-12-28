# -*- coding: utf-8 -*-
"""ZapTune: WARP и раздельное туннелирование по приложениям.

Два способа работы:
  * официальный клиент Cloudflare WARP (``warp-cli``): подключение всего трафика и статус;
  * собственный split tunneling: ``sing-box`` (TUN) с WireGuard-эндпоинтом Cloudflare WARP.
    Регистрация WARP выполняется напрямую через Cloudflare API (как в wgcf), правила
    маршрутизации — по именам процессов: «только выбранные приложения через WARP»
    (include) или «все, кроме выбранных» (exclude). Требует прав администратора для TUN.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

SINGBOX_VERSION = "1.12.12"
SINGBOX_URL = (
    "https://github.com/SagerNet/sing-box/releases/download/"
    f"v{SINGBOX_VERSION}/sing-box-{SINGBOX_VERSION}-windows-amd64.zip"
)
API_BASES = [
    "https://api.cloudflareclient.com/v0a2158",
    "https://api.cloudflareclient.com/v0a4005",
    "https://api.cloudflareclient.com/v0a4004",
]
API_HEADERS = {
    "Content-Type": "application/json",
    "Accept": "application/json",
    "User-Agent": "okhttp/3.12.1",
    "CF-Client-Version": "a-6.11-2223",
}
FALLBACK_ENDPOINT_IP = "162.159.192.1"
FALLBACK_ENDPOINT_PORT = 2408
_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def _decode(raw: bytes) -> str:
    for enc in ("utf-8", "oem", "cp1251"):
        try:
            return raw.decode(enc).strip()
        except Exception:
            continue
    return raw.decode("utf-8", "replace").strip()


def _run(args, timeout: int = 12):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout,
                           creationflags=_CREATE_NO_WINDOW)
        return p.returncode, _decode(p.stdout or b"")
    except Exception as e:  # noqa: BLE001
        return 1, f"{type(e).__name__}: {e}"


def find_warp_cli() -> Path | None:
    dirs = [
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Cloudflare" / "Cloudflare WARP",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Cloudflare" / "Cloudflare WARP",
    ]
    for d in dirs:
        exe = d / "warp-cli.exe"
        if exe.is_file():
            return exe
    return None


def _warp_install_dirs() -> list:
    return [
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Cloudflare" / "Cloudflare WARP",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Cloudflare" / "Cloudflare WARP",
    ]


def _find_wintun() -> Path | None:
    for d in _warp_install_dirs():
        f = d / "wintun.dll"
        if f.is_file():
            return f
    return None


def download_wintun(dst: Path, timeout: float = 90.0) -> bool:
    """Запасной вариант: скачать wintun.dll с wintun.net (если WARP не установлен)."""
    url = "https://www.wintun.net/builds/wintun-0.14.1.zip"
    tmp = Path(tempfile.mkdtemp(prefix="zaptune_wintun_"))
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "ZapTune"})
        zp = tmp / "wintun.zip"
        with urllib.request.urlopen(req, timeout=timeout) as r, open(zp, "wb") as f:
            shutil.copyfileobj(r, f)
        with zipfile.ZipFile(zp) as z:
            name = next((n for n in z.namelist() if n.lower().endswith("bin/amd64/wintun.dll")), None)
            if not name:
                return False
            dst.parent.mkdir(parents=True, exist_ok=True)
            with z.open(name) as src, open(dst, "wb") as out:
                shutil.copyfileobj(src, out)
        return dst.is_file()
    except Exception:
        return False
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


_AWG_KEYS = {"jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"}


def _norm_cidr(addr: str) -> str:
    a = str(addr).strip()
    if not a:
        return ""
    try:
        ip = ipaddress.ip_address(a)
        return a + ("/32" if ip.version == 4 else "/128")
    except Exception:
        try:
            ipaddress.ip_network(a, strict=False)
            return a
        except Exception:
            return a


def _split_endpoint(ep: str) -> tuple:
    ep = str(ep or "").strip()
    if not ep:
        return "", 51820
    if ep.startswith("["):
        host, _, rest = ep[1:].partition("]")
        port = rest.lstrip(":").strip()
        return host.strip(), int(port) if port.isdigit() else 51820
    if ep.count(":") == 1:
        host, port = ep.split(":", 1)
        return host.strip(), int(port) if port.strip().isdigit() else 51820
    return ep, 51820


def parse_wg_conf(text: str) -> dict:
    """Разбор .conf WireGuard / AmneziaVPN (INI: [Interface] + [Peer]...)."""
    section, iface, peers, cur, awg_keys = "", {}, [], None, []
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line.strip("[]").strip().lower()
            if section == "peer":
                cur = {}
                peers.append(cur)
            continue
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        kl = k.lower()
        if section == "interface":
            iface[kl] = v
            if kl in _AWG_KEYS:
                awg_keys.append(k)
        elif section == "peer" and cur is not None:
            cur[kl] = v
    if not iface.get("privatekey"):
        raise ValueError("нет PrivateKey в секции [Interface]")
    addresses = [_norm_cidr(x) for x in re.split(r"[,\s]+", iface.get("address", "")) if x.strip()]
    addresses = [a for a in addresses if a]
    if not addresses:
        raise ValueError("нет Address в секции [Interface]")
    wg_peers, ep_first = [], ""
    for p in peers:
        pub, ep = p.get("publickey"), p.get("endpoint")
        if not pub or not ep:
            continue
        host, port = _split_endpoint(ep)
        if not host:
            continue
        allowed = [_norm_cidr(x) for x in (p.get("allowedips") or "0.0.0.0/0, ::/0").split(",") if x.strip()]
        allowed = [a for a in allowed if a] or ["0.0.0.0/0", "::/0"]
        keep = int(p["persistentkeepalive"]) if str(p.get("persistentkeepalive", "")).isdigit() else 0
        wg_peers.append({"public_key": pub, "pre_shared_key": p.get("presharedkey", ""), "address": host,
                         "port": int(port), "allowed_ips": allowed, "keepalive": keep})
        if not ep_first:
            ep_first = f"{host}:{port}"
    if not wg_peers:
        raise ValueError("нет ни одного [Peer] с PublicKey и Endpoint")
    mtu = int(iface["mtu"]) if str(iface.get("mtu", "")).isdigit() else 0
    return {"private_key": iface["privatekey"], "addresses": addresses, "mtu": mtu, "dns": iface.get("dns", ""),
            "peers": wg_peers, "endpoint": ep_first, "awg": bool(awg_keys), "awg_keys": awg_keys}


def build_wg_endpoint_from_conf(conf_text: str) -> dict:
    """WireGuard-эндпоинт sing-box из .conf Amnezia/WireGuard."""
    info = parse_wg_conf(conf_text)
    peers = []
    for p in info["peers"]:
        host = p["address"]
        ip = host
        try:
            ipaddress.ip_address(host)
        except Exception:
            try:
                ip = socket.gethostbyname(host)
            except Exception:
                ip = host
        peer = {"address": ip, "port": int(p["port"]), "public_key": p["public_key"],
                "allowed_ips": p["allowed_ips"] or ["0.0.0.0/0", "::/0"],
                "persistent_keepalive_interval": int(p.get("keepalive") or 25)}
        if p.get("pre_shared_key"):
            peer["pre_shared_key"] = p["pre_shared_key"]
        peers.append(peer)
    return {"type": "wireguard", "tag": "warp", "mtu": int(info.get("mtu") or 1280),
            "address": list(info["addresses"]), "private_key": info["private_key"], "peers": peers}


def _socks5_https_trace(port: int, host: str = "www.cloudflare.com", path: str = "/cdn-cgi/trace",
                        timeout: float = 9.0) -> tuple:
    """Проверка туннеля: HTTPS-запрос через локальный SOCKS5 sing-box."""
    t0 = time.perf_counter()
    s = None
    try:
        s = socket.create_connection(("127.0.0.1", int(port)), timeout=timeout)
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        r = s.recv(2)
        if len(r) < 2 or r[0] != 5 or r[1] != 0:
            return False, "SOCKS5: прокси недоступен"
        hb = host.encode("idna")
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack(">H", 443))
        r = s.recv(4)
        if len(r) < 4 or r[0] != 5 or r[1] != 0:
            return False, f"VPN не пускает трафик (SOCKS код {r[1] if len(r) > 1 else '?'})"
        atyp = r[3]
        if atyp == 1:
            s.recv(6)
        elif atyp == 4:
            s.recv(18)
        elif atyp == 3:
            ln = s.recv(1)
            s.recv((ln[0] if ln else 0) + 2)
        ss = ssl.create_default_context().wrap_socket(s, server_hostname=host)
        s = None
        ss.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ZapTune\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while len(data) < 4096:
            try:
                ch = ss.recv(2048)
            except Exception:
                break
            if not ch:
                break
            data += ch
            if b"\r\n\r\n" in data and b"warp=" in data:
                break
        try:
            ss.close()
        except Exception:
            pass
        txt = data.decode("utf-8", "replace")
        first = txt.split("\r\n", 1)[0]
        if " 200 " not in first:
            return False, f"VPN: неожиданный ответ проверки ({first[:40]})"
        kv = {}
        for line in txt.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                kv[k.strip()] = v.strip()
        ms = round((time.perf_counter() - t0) * 1000)
        return True, f"Соединение работает: IP {kv.get('ip', '?')}, задержка {ms} мс"
    except Exception as e:  # noqa: BLE001
        return False, f"Соединение не работает: {type(e).__name__}: {str(e)[:90]}"
    finally:
        try:
            if s is not None:
                s.close()
        except Exception:
            pass


class WarpManager:
    def __init__(self, data_dir: Path, log_cb=None, simulate: bool = False,
                 app_dir: Path | None = None, resource_dir: Path | None = None):
        self.data_dir = Path(data_dir)
        self.work_dir = self.data_dir / "warp"
        self.cfg_path = self.data_dir / "warp.json"
        self.creds_path = self.data_dir / "warp_creds.json"
        self.amnezia_path = self.data_dir / "amnezia.json"
        self.amnezia = {"profiles": [], "active": ""}
        self.sb_config_path = self.work_dir / "singbox.json"
        self.log_path = self.work_dir / "warp.log"
        self.log_cb = log_cb or (lambda level, msg: None)
        self.simulate = simulate
        self.app_dir = Path(app_dir) if app_dir else self.data_dir.parent
        self.resource_dir = Path(resource_dir) if resource_dir else self.app_dir
        self.lock = threading.RLock()
        self.cfg = {"apps": [], "mode": "include", "auto_start": False, "provider": "warp"}
        self.error = ""
        self._load()
        self._load_amnezia()
        self._sing_proc = None
        self._sing_started = None
        self._sim_connected = False
        self._sim_sing = False
        self._warp_status = {"status": "unknown", "mode": "", "available": find_warp_cli() is not None,
                             "checked_at": 0.0, "error": ""}
        self._refreshing = False

    # ---------- persistence ----------
    def _load(self):
        try:
            if self.cfg_path.is_file():
                data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    if isinstance(data.get("apps"), list):
                        self.cfg["apps"] = [str(x) for x in data["apps"] if str(x).strip()]
                    if data.get("mode") in ("include", "exclude"):
                        self.cfg["mode"] = data["mode"]
                    self.cfg["auto_start"] = bool(data.get("auto_start"))
                    if data.get("provider") in ("warp", "amnezia"):
                        self.cfg["provider"] = data["provider"]
        except Exception:
            pass

    def _load_amnezia(self):
        try:
            if self.amnezia_path.is_file():
                data = json.loads(self.amnezia_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("profiles"), list):
                    profs = [p for p in data["profiles"]
                             if isinstance(p, dict) and p.get("id") and isinstance(p.get("conf"), str)]
                    self.amnezia = {"profiles": profs, "active": str(data.get("active") or "")}
        except Exception:
            pass
        ids = [p["id"] for p in self.amnezia.get("profiles") or []]
        if self.amnezia.get("active") not in ids:
            self.amnezia["active"] = ids[0] if ids else ""

    def _save_amnezia(self):
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            with self.lock:
                data = json.loads(json.dumps(self.amnezia))
            tmp = self.amnezia_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(tmp, self.amnezia_path)
        except Exception:
            pass

    def amnezia_active(self):
        with self.lock:
            aid = self.amnezia.get("active")
            for p in self.amnezia.get("profiles") or []:
                if p.get("id") == aid:
                    return dict(p)
        return None

    def amnezia_add(self, filename: str, text: str):
        if not text or len(str(text)) > 200_000:
            return False, "Пустой или слишком большой файл конфигурации"
        text = str(text).replace("\r\n", "\n")
        try:
            info = parse_wg_conf(text)
        except Exception as e:  # noqa: BLE001
            return False, f"Не удалось разобрать .conf: {e}"
        pid = hashlib.sha1(text.strip().encode("utf-8", "replace")).hexdigest()[:10]
        name = os.path.basename(str(filename or "config.conf").replace("\\", "/"))[:80] or "config.conf"
        warn = ""
        if info.get("awg"):
            warn = ("В конфиге есть параметры AmneziaWG (Jc/Jmin/Jmax/S1/S2/H1–H4/I*) — sing-box их не применяет. "
                    "Если соединение не поднимется, нужен .conf в режиме обычного WireGuard.")
        prof = {"id": pid, "name": name, "conf": text, "endpoint": info.get("endpoint") or "",
                "addresses": info.get("addresses") or [], "awg": bool(info.get("awg")),
                "warning": warn, "added_at": time.time()}
        with self.lock:
            profs = [p for p in (self.amnezia.get("profiles") or []) if p.get("id") != pid]
            profs.append(prof)
            self.amnezia["profiles"] = profs
            ids = [p["id"] for p in profs]
            if self.amnezia.get("active") not in ids:
                self.amnezia["active"] = pid
            self._save_amnezia()
        self.log_cb("ok", f"Amnezia: конфиг «{name}» загружен ({prof['endpoint'] or 'endpoint не указан'})")
        if warn:
            self.log_cb("warn", "Amnezia: " + warn)
        return True, ""

    def amnezia_remove(self, pid: str):
        pid = str(pid or "")
        restart = False
        with self.lock:
            profs = self.amnezia.get("profiles") or []
            if not any(p.get("id") == pid for p in profs):
                return False, "Конфиг не найден"
            was_active = self.amnezia.get("active") == pid
            self.amnezia["profiles"] = [p for p in profs if p.get("id") != pid]
            if was_active:
                self.amnezia["active"] = self.amnezia["profiles"][0]["id"] if self.amnezia["profiles"] else ""
            self._save_amnezia()
        if was_active and (self.cfg.get("provider") or "warp") == "amnezia" and self.split_running():
            self.stop_split()
            restart = True
        self.log_cb("info", "Amnezia: конфиг удалён")
        return True, ("Туннель остановлен — выберите или загрузите следующий конфиг и запустите снова" if restart else "")

    def amnezia_select(self, pid: str):
        pid = str(pid or "")
        with self.lock:
            profs = self.amnezia.get("profiles") or []
            prof = next((p for p in profs if p.get("id") == pid), None)
            if prof is None:
                return False, "Конфиг не найден"
            self.amnezia["active"] = pid
            self._save_amnezia()
            name = prof.get("name") or pid
        if (self.cfg.get("provider") or "warp") == "amnezia" and self.split_running():
            self.stop_split()
            ok, err = self.start_split()
            if not ok:
                return False, err
            self.log_cb("ok", f"Amnezia: активный конфиг «{name}», туннель перезапущен на нём")
            return True, ""
        self.log_cb("info", f"Amnezia: выбран конфиг «{name}»")
        return True, ""

    def _save(self):
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.cfg_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.cfg, ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(tmp, self.cfg_path)
        except Exception:
            pass

    def update_config(self, patch: dict):
        if not isinstance(patch, dict):
            return False, "Некорректные данные"
        with self.lock:
            if "apps" in patch and isinstance(patch["apps"], list):
                seen, apps = set(), []
                for a in patch["apps"]:
                    name = os.path.basename(str(a).strip().replace("\\", "/"))
                    if not name or len(name) > 120:
                        continue
                    key = name.lower()
                    if not key.endswith(".exe"):
                        key += ".exe"
                        name += ".exe"
                    if key not in seen:
                        seen.add(key)
                        apps.append(name)
                self.cfg["apps"] = apps[:200]
            if "mode" in patch:
                if patch["mode"] not in ("include", "exclude"):
                    return False, "Режим должен быть include или exclude"
                self.cfg["mode"] = patch["mode"]
            if "auto_start" in patch:
                self.cfg["auto_start"] = bool(patch["auto_start"])
            if "provider" in patch:
                if patch["provider"] not in ("warp", "amnezia"):
                    return False, "Источник VPN должен быть warp или amnezia"
                self.cfg["provider"] = patch["provider"]
            self._save()
        return True, ""

    # ---------- warp-cli ----------
    def _refresh_worker(self):
        try:
            res = {"status": "unknown", "mode": "", "available": True, "checked_at": time.time(), "error": ""}
            if self.simulate:
                res["status"] = "Connected" if self._sim_connected else "Disconnected"
                res["mode"] = "Warp"
                self._warp_status = res
                return
            cli = find_warp_cli()
            if cli is None:
                res.update({"status": "not_installed", "available": False, "error": "Cloudflare WARP не установлен"})
                self._warp_status = res
                return
            rc, out = _run([str(cli), "--json", "status"], timeout=8)
            if rc != 0:
                res.update({"status": "unknown", "error": (out or f"код {rc}")[:200]})
                self._warp_status = res
                return
            try:
                obj = json.loads(out)
            except Exception:
                res.update({"status": "unknown", "error": "не удалось разобрать ответ warp-cli"})
                self._warp_status = res
                return
            status = str(obj.get("status") or "Unknown")
            mode = ""
            reason = obj.get("reason")
            if isinstance(reason, dict):
                for v in reason.values():
                    if isinstance(v, dict):
                        cur = v.get("current")
                        if isinstance(cur, dict) and cur.get("operation_mode"):
                            mode = str(cur["operation_mode"])
                            break
            res.update({"status": status, "mode": mode, "error": ""})
            self._warp_status = res
        except Exception as e:  # noqa: BLE001
            self._warp_status = {"status": "unknown", "mode": "", "available": True,
                                 "checked_at": time.time(), "error": str(e)[:200]}
        finally:
            self._refreshing = False

    def _kick_refresh(self):
        if not self._refreshing:
            self._refreshing = True
            threading.Thread(target=self._refresh_worker, daemon=True, name="zaptune-warp-status").start()

    def official_status(self) -> dict:
        now = time.time()
        with self.lock:
            st = dict(self._warp_status)
            stale = (now - float(st.get("checked_at") or 0)) > 30.0
        if stale:
            self._kick_refresh()
        return st

    def connect_official(self):
        if self.simulate:
            self._sim_connected = True
            self._warp_status.update({"status": "Connected", "checked_at": 0, "error": ""})
            self.log_cb("ok", "WARP (симуляция): подключён")
            return True, ""
        if self.split_running():
            self.stop_split()
        cli = find_warp_cli()
        if cli is None:
            return False, "Cloudflare WARP не установлен (не найден warp-cli.exe)"
        self.log_cb("info", "WARP: подключаю Cloudflare WARP…")
        rc, out = _run([str(cli), "mode", "warp"], timeout=12)
        # ошибка mode не критична, если режим уже установлен
        rc2, out2 = _run([str(cli), "connect"], timeout=15)
        if rc2 != 0:
            err = (out2 or out or f"код {rc2}")[:240]
            self.log_cb("err", "WARP: не удалось подключиться: " + err)
            return False, "Не удалось подключить WARP: " + err
        with self.lock:
            self._warp_status.update({"status": "Connected", "checked_at": time.time(), "error": ""})
        self.log_cb("ok", "WARP: команда подключения отправлена (весь трафик)")
        return True, ""

    def disconnect_official(self):
        if self.simulate:
            self._sim_connected = False
            self._warp_status.update({"status": "Disconnected", "checked_at": 0, "error": ""})
            self.log_cb("info", "WARP (симуляция): отключён")
            return True, ""
        cli = find_warp_cli()
        if cli is None:
            return False, "Cloudflare WARP не установлен"
        rc, out = _run([str(cli), "disconnect"], timeout=15)
        with self.lock:
            self._warp_status.update({"status": "Disconnected", "checked_at": time.time(), "error": ""})
        if rc != 0:
            return False, "Не удалось отключить WARP: " + (out or f"код {rc}")[:200]
        self.log_cb("info", "WARP: отключён")
        return True, ""

    # ---------- sing-box / split tunneling ----------
    def _component_dirs(self) -> list:
        return [self.work_dir, self.app_dir / "warp", self.resource_dir / "warp"]

    def find_singbox(self) -> Path | None:
        for d in self._component_dirs():
            exe = d / "sing-box.exe"
            if exe.is_file():
                return exe
        return None

    def _ensure_runtime(self) -> tuple:
        """Гарантирует sing-box.exe и wintun.dll в work_dir. Возвращает (exe, err)."""
        exe = self.work_dir / "sing-box.exe"
        src_exe = None
        for d in self._component_dirs():
            if (d / "sing-box.exe").is_file():
                src_exe = d / "sing-box.exe"
                break
        if src_exe is None:
            return None, "Не найден sing-box.exe — установите компонент раздельного туннелирования"
        self.work_dir.mkdir(parents=True, exist_ok=True)
        if exe.resolve() != src_exe.resolve():
            try:
                shutil.copy2(src_exe, exe)
            except Exception as e:  # noqa: BLE001
                # возможно, каталог только для чтения — запускаем из исходного каталога
                exe = src_exe
                self.log_cb("warn", f"WARP: не удалось скопировать sing-box.exe: {e}")
        wintun_dst = exe.parent / "wintun.dll"
        if not wintun_dst.is_file():
            src_dll = None
            for d in self._component_dirs():
                if (d / "wintun.dll").is_file():
                    src_dll = d / "wintun.dll"
                    break
            if src_dll is None:
                src_dll = _find_wintun()
            if src_dll is None:
                return None, "Не найден wintun.dll (нужен для TUN-интерфейса sing-box)"
            try:
                shutil.copy2(src_dll, wintun_dst)
            except Exception as e:  # noqa: BLE001
                return None, f"Не удалось подготовить wintun.dll: {e}"
        return exe, ""

    def install_components(self):
        """Скачать sing-box нужной версии и подготовить work_dir (sing-box.exe + wintun.dll)."""
        if self.simulate:
            self.log_cb("ok", "WARP (симуляция): компоненты «установлены»")
            return True, ""
        self.log_cb("info", f"WARP: скачиваю sing-box {SINGBOX_VERSION}…")
        self.work_dir.mkdir(parents=True, exist_ok=True)
        tmp = Path(tempfile.mkdtemp(prefix="zaptune_sb_"))
        try:
            req = urllib.request.Request(SINGBOX_URL, headers={"User-Agent": "ZapTune"})
            zip_path = tmp / "sing-box.zip"
            with urllib.request.urlopen(req, timeout=120) as r, open(zip_path, "wb") as f:
                shutil.copyfileobj(r, f)
            found = None
            with zipfile.ZipFile(zip_path) as z:
                for name in z.namelist():
                    if name.lower().endswith("sing-box.exe"):
                        found = name
                        break
                if not found:
                    return False, "В архиве sing-box не найден sing-box.exe"
                with z.open(found) as src, open(self.work_dir / "sing-box.exe", "wb") as dst:
                    shutil.copyfileobj(src, dst)
                for name in z.namelist():
                    if name.lower().endswith("/license"):
                        (self.work_dir / "sing-box.LICENSE.txt").write_bytes(z.read(name))
                        break
            wintun_dst = self.work_dir / "wintun.dll"
            if not wintun_dst.is_file():
                src_dll = _find_wintun()
                if src_dll is not None:
                    shutil.copy2(src_dll, wintun_dst)
                elif not download_wintun(wintun_dst):
                    return False, "sing-box скачан, но не удалось получить wintun.dll (нет Cloudflare WARP и недоступен wintun.net)"
            self.log_cb("ok", f"WARP: компонент sing-box {SINGBOX_VERSION} установлен")
            return True, ""
        except Exception as e:  # noqa: BLE001
            err = f"Не удалось скачать sing-box: {e}"
            self.log_cb("err", "WARP: " + err)
            return False, err
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def _register(self) -> dict:
        """Регистрация бесплатного устройства WARP через Cloudflare API (ключи X25519)."""
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives import serialization

        priv = X25519PrivateKey.generate()
        priv_b64 = base64.b64encode(priv.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())).decode()
        pub_b64 = base64.b64encode(priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
        body = {
            "install_id": "", "fcm_token": "",
            "tos": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "key": pub_b64, "type": "Android", "locale": "en_US",
        }
        last_err = ""
        for base in API_BASES:
            try:
                req = urllib.request.Request(base + "/reg", data=json.dumps(body).encode("utf-8"),
                                             headers=API_HEADERS, method="POST")
                with urllib.request.urlopen(req, timeout=20) as r:
                    reg = json.loads(r.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                last_err = f"HTTP {e.code}"
                if e.code in (404, 405):
                    continue
                break
            except Exception as e:  # noqa: BLE001
                last_err = str(e)
                break
            dev = reg.get("id")
            cfg = reg.get("config") or {}
            peers = cfg.get("peers") or []
            if not dev or not peers:
                last_err = "некорректный ответ регистрации"
                continue
            # включаем WARP на аккаунте
            hdr = dict(API_HEADERS)
            if reg.get("token"):
                hdr["Authorization"] = "Bearer " + str(reg["token"])
            try:
                req2 = urllib.request.Request(base + f"/reg/{dev}", data=json.dumps({"warp_enabled": True}).encode("utf-8"),
                                              headers=hdr, method="PATCH")
                urllib.request.urlopen(req2, timeout=20).read()
            except Exception:
                pass
            peer = peers[0]
            endpoint = str((peer.get("endpoint") or {}).get("host") or f"engage.cloudflareclient.com:{FALLBACK_ENDPOINT_PORT}")
            host, _, port = endpoint.rpartition(":")
            try:
                ep_ip = socket.gethostbyname(host) if host else FALLBACK_ENDPOINT_IP
            except Exception:
                ep_ip = FALLBACK_ENDPOINT_IP
            iface = cfg.get("interface") or {}
            addrs = iface.get("addresses") or {}
            v4 = addrs.get("v4") or "172.16.0.2"
            client_id = str(cfg.get("client_id") or "")
            try:
                reserved = list(base64.b64decode(client_id)[:3])
            except Exception:
                reserved = []
            creds = {
                "private_key": priv_b64, "public_key": pub_b64,
                "peer_public_key": peer.get("public_key", ""),
                "endpoint_host": host or "engage.cloudflareclient.com",
                "endpoint_ip": ep_ip, "endpoint_port": int(port or FALLBACK_ENDPOINT_PORT),
                "ipv4": v4, "reserved": reserved,
                "device_id": dev, "account_type": (reg.get("account") or {}).get("account_type", "free"),
                "created_at": time.time(),
            }
            return creds
        raise RuntimeError(last_err or "не удалось зарегистрировать WARP")

    def _ensure_creds(self, force: bool = False) -> dict:
        if not force and self.creds_path.is_file():
            try:
                data = json.loads(self.creds_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("private_key") and data.get("peer_public_key"):
                    return data
            except Exception:
                pass
        creds = self._register()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.creds_path.write_text(json.dumps(creds, ensure_ascii=False, indent=1), encoding="utf-8")
        return creds

    @staticmethod
    def _expand_apps(apps: list) -> list:
        out = []
        for a in apps:
            name = str(a).strip()
            if not name:
                continue
            variants = [name]
            if name.lower().endswith(".exe"):
                variants.append(name[:-4])
            for v in variants:
                if v not in out:
                    out.append(v)
        return out

    def build_singbox_config(self, creds: dict, apps: list, mode: str = "include",
                             tun: bool = True, socks_port: int | None = None) -> dict:
        names = self._expand_apps(apps)
        rules = []
        if mode == "include":
            if names:
                rules.append({"process_name": names, "outbound": "warp"})
            rules.append({"ip_is_private": True, "outbound": "direct"})
            final = "direct"
        else:
            rules.append({"ip_is_private": True, "outbound": "direct"})
            if names:
                rules.append({"process_name": names, "outbound": "direct"})
            final = "warp"
        inbounds = []
        if socks_port:
            inbounds.append({"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": int(socks_port)})
        if tun:
            inbounds.append({
                "type": "tun", "tag": "tun-in", "interface_name": "ZapTuneWARP",
                "address": ["172.19.0.1/30"], "mtu": 1400,
                "auto_route": True, "strict_route": False, "stack": "mixed",
            })
        if creds.get("conf"):
            # профиль AmneziaVPN / WireGuard (.conf)
            endpoint = build_wg_endpoint_from_conf(creds["conf"])
        else:
            endpoint = {
                "type": "wireguard", "tag": "warp", "mtu": 1280,
                "address": [str(creds.get("ipv4") or "172.16.0.2") + "/32"],
                "private_key": creds["private_key"],
                "peers": [{
                    "address": creds.get("endpoint_ip") or FALLBACK_ENDPOINT_IP,
                    "port": int(creds.get("endpoint_port") or FALLBACK_ENDPOINT_PORT),
                    "public_key": creds["peer_public_key"],
                    "allowed_ips": ["0.0.0.0/0", "::/0"],
                    "reserved": list(creds.get("reserved") or []),
                    "persistent_keepalive_interval": 25,
                }],
            }
        return {
            "log": {"level": "info", "timestamp": True, "output": "singbox.log"},
            "dns": {
                "servers": [{"type": "https", "tag": "dns-warp", "server": "1.1.1.1", "detour": "warp"}],
                "final": "dns-warp",
            },
            "inbounds": inbounds,
            "endpoints": [endpoint],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "auto_detect_interface": True,
                "default_domain_resolver": "dns-warp",
                "rules": rules,
                "final": final,
            },
        }

    def vpn_udp_ports(self) -> list:
        """UDP-порты endpoint'ов активного VPN (split WARP/Amnezia или официальный WARP).

        winws2 не должен перехватывать (и десинкать) пакеты самого туннеля: иначе WARP /
        AmneziaWG перестаёт работать во время автоподбора и смены стратегий.
        """
        ports = set()
        with self.lock:
            provider = self.cfg.get("provider") or "warp"
            split_on = self.split_running()
        if split_on:
            if provider == "amnezia":
                prof = self.amnezia_active()
                if prof:
                    try:
                        info = parse_wg_conf(prof.get("conf") or "")
                        for p in info.get("peers") or []:
                            try:
                                ports.add(int(p.get("port") or 0))
                            except Exception:
                                pass
                    except Exception:
                        pass
            else:
                creds = {}
                try:
                    if self.creds_path.is_file():
                        creds = json.loads(self.creds_path.read_text(encoding="utf-8"))
                except Exception:
                    creds = {}
                try:
                    ports.add(int(creds.get("endpoint_port") or FALLBACK_ENDPOINT_PORT))
                except Exception:
                    ports.add(FALLBACK_ENDPOINT_PORT)
        try:
            st = str((self.official_status() or {}).get("status") or "").lower()
            if st in ("connected", "connecting"):
                # официальный клиент Cloudflare WARP ходит по WireGuard на эти UDP-порты
                ports.update((2408, 500, 1701, 4500))
        except Exception:
            pass
        return sorted(p for p in ports if 0 < p < 65536)

    def split_running(self) -> bool:
        if self.simulate:
            return bool(self._sim_sing)
        p = self._sing_proc
        if p is None:
            return False
        if p.poll() is None:
            return True
        self._sing_proc = None
        self._sing_started = None
        return False

    def start_split(self):
        with self.lock:
            if self.split_running():
                return True, ""
            apps = list(self.cfg.get("apps") or [])
            mode = self.cfg.get("mode") or "include"
            if not apps:
                return False, "Выберите приложения (или добавьте .exe вручную) — иначе раздельный туннель не имеет смысла"
            if self.simulate:
                self._sim_sing = True
                self._sing_started = time.time()
                self.error = ""
                self.log_cb("ok", "WARP split tunneling (симуляция): запущен, приложений: %d (%s)" % (len(apps), mode))
                return True, ""
            self.error = ""
            self.work_dir.mkdir(parents=True, exist_ok=True)
            exe, err = self._ensure_runtime()
            if exe is None:
                self.error = err
                self.log_cb("err", "WARP split: " + err)
                return False, err
            # официальный клиент и sing-box TUN одновременно не нужны
            cli = find_warp_cli()
            if cli is not None:
                try:
                    st = self.official_status()
                    if str(st.get("status", "")).lower() in ("connected", "connecting"):
                        _run([str(cli), "disconnect"], timeout=10)
                        self.log_cb("info", "WARP: клиент Cloudflare WARP отключён перед запуском раздельного туннеля")
                except Exception:
                    pass
            provider = self.cfg.get("provider") or "warp"
            if provider == "amnezia":
                prof = self.amnezia_active()
                if prof is None:
                    self.error = "Не загружен .conf Amnezia/WireGuard — загрузите файл и выберите профиль"
                    self.log_cb("err", "WARP split: " + self.error)
                    return False, self.error
                try:
                    build_wg_endpoint_from_conf(prof["conf"])
                except Exception as e:  # noqa: BLE001
                    self.error = f"Некорректный .conf Amnezia/WireGuard: {e}"
                    self.log_cb("err", "WARP split: " + self.error)
                    return False, self.error
                source = prof
            else:
                try:
                    source = self._ensure_creds()
                except Exception as e:  # noqa: BLE001
                    self.error = f"Не удалось зарегистрировать WARP: {e}"
                    self.log_cb("err", "WARP split: " + self.error)
                    return False, self.error
            cfg = self.build_singbox_config(source, apps, mode)
            self.sb_config_path.write_text(json.dumps(cfg, ensure_ascii=False, indent=1), encoding="utf-8")
            try:
                self.log_path.write_bytes(b"")
            except Exception:
                pass
            try:
                logf = open(self.log_path, "wb")
            except Exception:
                logf = subprocess.DEVNULL
            try:
                proc = subprocess.Popen([str(exe), "run", "-c", str(self.sb_config_path)], cwd=str(exe.parent),
                                        stdout=logf, stderr=subprocess.STDOUT, creationflags=_CREATE_NO_WINDOW)
            except Exception as e:  # noqa: BLE001
                self.error = f"Не удалось запустить sing-box: {e}"
                self.log_cb("err", "WARP split: " + self.error)
                return False, self.error
            finally:
                try:
                    if logf is not subprocess.DEVNULL:
                        logf.close()
                except Exception:
                    pass
            time.sleep(2.0)
            if proc.poll() is not None:
                tail = " | ".join(self.log_tail(4))
                self.error = "sing-box завершился сразу" + (f": {tail[:280]}" if tail else f" (код {proc.returncode})")
                self.log_cb("err", "WARP split: " + self.error)
                return False, self.error
            self._sing_proc = proc
            self._sing_started = time.time()
            self.log_cb("ok", "WARP split tunneling запущен: %s, приложений: %d" %
                        ("только выбранные" if mode == "include" else "все, кроме выбранных", len(apps)))
            return True, ""

    def stop_split(self):
        with self.lock:
            if self.simulate:
                was = self._sim_sing
                self._sim_sing = False
                self._sing_started = None
                if was:
                    self.log_cb("info", "WARP split tunneling (симуляция): остановлен")
                return True, ""
            proc = self._sing_proc
            self._sing_proc = None
            self._sing_started = None
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=4)
                    except Exception:
                        proc.kill()
            except Exception:
                pass
            self.log_cb("info", "WARP split tunneling остановлен")
        return True, ""

    def check_endpoint(self, kind: str = "warp", pid: str | None = None):
        """Проверка работоспособности конфига: поднимает sing-box с SOCKS-входом и делает HTTPS-запрос через туннель."""
        kind = "amnezia" if kind == "amnezia" else "warp"
        if self.simulate:
            if kind == "amnezia":
                with self.lock:
                    prof = next((p for p in (self.amnezia.get("profiles") or [])
                                 if p.get("id") == (pid or self.amnezia.get("active"))), None)
                if prof is None:
                    return False, "Конфиг не выбран"
            return True, "Проверка (симуляция): соединение работает, задержка 120 мс"
        if kind == "amnezia":
            with self.lock:
                prof = next((p for p in (self.amnezia.get("profiles") or [])
                             if p.get("id") == (pid or self.amnezia.get("active"))), None)
            if prof is None:
                return False, "Конфиг не найден"
            try:
                build_wg_endpoint_from_conf(prof["conf"])
            except Exception as e:  # noqa: BLE001
                return False, f"Некорректный .conf: {e}"
            source = prof
        else:
            try:
                source = self._ensure_creds()
            except Exception as e:  # noqa: BLE001
                return False, f"Не удалось получить конфигурацию WARP: {e}"
        exe, err = self._ensure_runtime()
        if exe is None:
            return False, err
        try:
            s = socket.socket()
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
            s.close()
        except Exception as e:  # noqa: BLE001
            return False, f"Нет свободного локального порта: {e}"
        try:
            cfg = self.build_singbox_config(source, [], "exclude", tun=False, socks_port=port)
        except Exception as e:  # noqa: BLE001
            return False, f"Ошибка сборки тестового конфига: {e}"
        cfg["log"] = {"level": "warn", "timestamp": False}
        chk_cfg = self.work_dir / "check.json"
        chk_log = self.work_dir / "check.log"
        self.work_dir.mkdir(parents=True, exist_ok=True)
        try:
            chk_cfg.write_text(json.dumps(cfg, ensure_ascii=False, indent=1), encoding="utf-8")
            chk_log.write_bytes(b"")
        except Exception:
            pass
        logf = subprocess.DEVNULL
        proc = None
        try:
            try:
                logf = open(chk_log, "wb")
            except Exception:
                logf = subprocess.DEVNULL
            proc = subprocess.Popen([str(exe), "run", "-c", str(chk_cfg)], cwd=str(exe.parent),
                                    stdout=logf, stderr=subprocess.STDOUT, creationflags=_CREATE_NO_WINDOW)
            deadline = time.time() + 8.0
            ready = False
            while time.time() < deadline:
                if proc.poll() is not None:
                    break
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                        ready = True
                        break
                except Exception:
                    time.sleep(0.15)
            if not ready:
                tail = ""
                try:
                    tail = " | ".join(ln.strip() for ln in chk_log.read_text(encoding="utf-8", errors="replace").splitlines()[-2:])
                except Exception:
                    pass
                return False, "sing-box не запустился" + (f": {tail[:200]}" if tail else f" (код {proc.returncode})")
            return _socks5_https_trace(port, timeout=9.0)
        except Exception as e:  # noqa: BLE001
            return False, f"Ошибка проверки: {e}"
        finally:
            try:
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except Exception:
                        proc.kill()
            except Exception:
                pass
            try:
                if logf is not subprocess.DEVNULL:
                    logf.close()
            except Exception:
                pass
            for f in (chk_cfg,):
                try:
                    f.unlink()
                except Exception:
                    pass

    def ensure_started(self):
        if not self.cfg.get("auto_start"):
            return
        if not self.split_running():
            self.start_split()

    # ---------- misc ----------
    def log_tail(self, n: int = 60) -> list:
        try:
            if not self.log_path.is_file():
                return []
            with open(self.log_path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 32000))
                raw = f.read().decode("utf-8", "replace")
            raw = re.sub(r"\x1b\[[0-9;]*m", "", raw)
            return [ln.rstrip() for ln in raw.splitlines() if ln.strip()][-n:]
        except Exception:
            return []

    @staticmethod
    def list_processes() -> list:
        if psutil is None:
            return []
        found = {}
        skip = ("\\windows\\system32\\", "\\windows\\syswow64\\", "\\windowspowershell\\", "\\microsoft.net\\")
        for p in psutil.process_iter(["name", "exe"]):
            try:
                path = p.info.get("exe") or ""
                name = p.info.get("name") or ""
                if not path or not name:
                    continue
                low = path.lower()
                if low.startswith("c:\\windows\\") and any(s in low for s in skip):
                    continue
                key = low
                if key in found:
                    found[key]["count"] += 1
                else:
                    found[key] = {"name": name, "path": path, "count": 1}
            except Exception:
                pass
        return sorted(found.values(), key=lambda x: x["name"].lower())

    def shutdown(self):
        try:
            self.stop_split()
        except Exception:
            pass

    def snapshot(self) -> dict:
        with self.lock:
            cfg = dict(self.cfg)
            apps = list(cfg.get("apps") or [])
            running = self.split_running()
            started = self._sing_started
        st = self.official_status()
        sb = self.find_singbox()
        err_rt = ""
        if self.simulate:
            sb_ready = True
        else:
            sb_ready = False
            if sb is not None:
                # проверяем только наличие wintun.dll (без копирования 37 МБ на каждый снапшот)
                wintun_ok = ((sb.parent / "wintun.dll").is_file() or (self.work_dir / "wintun.dll").is_file()
                             or _find_wintun() is not None)
                sb_ready = bool(wintun_ok)
                if not wintun_ok:
                    err_rt = "не найден wintun.dll для TUN-интерфейса"
        now = time.time()
        return {
            "official": dict(st),
            "config": {"apps": apps, "mode": cfg.get("mode") or "include",
                       "auto_start": bool(cfg.get("auto_start")),
                       "provider": cfg.get("provider") or "warp"},
            "amnezia": self._amnezia_snapshot(),
            "split": {
                "running": bool(running),
                "started_at": started,
                "uptime": round(now - started, 1) if (running and started) else None,
                "error": "" if running else self.error,
                "simulate": self.simulate,
            },
            "components": {
                "singbox": sb is not None,
                "singbox_ready": sb_ready,
                "singbox_version": SINGBOX_VERSION,
                "singbox_url": SINGBOX_URL,
                "wintun": bool(self.simulate or _find_wintun() is not None or (self.work_dir / "wintun.dll").is_file()),
                "warp_cli": find_warp_cli() is not None,
                "error": err_rt,
            },
            "log_tail": self.log_tail(50),
            "work_dir": str(self.work_dir),
            "creds_present": bool(self.creds_path.is_file() or (self.amnezia.get("profiles"))),
        }

    def _amnezia_snapshot(self) -> dict:
        with self.lock:
            aid = self.amnezia.get("active") or ""
            profs = []
            for p in self.amnezia.get("profiles") or []:
                profs.append({"id": p.get("id"), "name": p.get("name") or "config.conf",
                              "endpoint": p.get("endpoint") or "", "addresses": p.get("addresses") or [],
                              "awg": bool(p.get("awg")), "warning": p.get("warning") or "",
                              "added_at": p.get("added_at"), "active": p.get("id") == aid})
        return {"profiles": profs, "active": aid}
