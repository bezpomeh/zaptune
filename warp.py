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
import json
import os
import re
import shutil
import socket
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


class WarpManager:
    def __init__(self, data_dir: Path, log_cb=None, simulate: bool = False,
                 app_dir: Path | None = None, resource_dir: Path | None = None):
        self.data_dir = Path(data_dir)
        self.work_dir = self.data_dir / "warp"
        self.cfg_path = self.data_dir / "warp.json"
        self.creds_path = self.data_dir / "warp_creds.json"
        self.sb_config_path = self.work_dir / "singbox.json"
        self.log_path = self.work_dir / "warp.log"
        self.log_cb = log_cb or (lambda level, msg: None)
        self.simulate = simulate
        self.app_dir = Path(app_dir) if app_dir else self.data_dir.parent
        self.resource_dir = Path(resource_dir) if resource_dir else self.app_dir
        self.lock = threading.RLock()
        self.cfg = {"apps": [], "mode": "include", "auto_start": False}
        self.error = ""
        self._load()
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
        except Exception:
            pass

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
        self.log_cb("info", "WARP: подключаю официальный клиент…")
        rc, out = _run([str(cli), "mode", "warp"], timeout=12)
        # ошибка mode не критична, если режим уже установлен
        rc2, out2 = _run([str(cli), "connect"], timeout=15)
        if rc2 != 0:
            err = (out2 or out or f"код {rc2}")[:240]
            self.log_cb("err", "WARP: не удалось подключиться: " + err)
            return False, "Не удалось подключить WARP: " + err
        with self.lock:
            self._warp_status["checked_at"] = 0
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
            self._warp_status["checked_at"] = 0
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
                        self.log_cb("info", "WARP: официальный клиент отключён перед запуском split tunneling")
                except Exception:
                    pass
            try:
                creds = self._ensure_creds()
            except Exception as e:  # noqa: BLE001
                self.error = f"Не удалось зарегистрировать WARP: {e}"
                self.log_cb("err", "WARP split: " + self.error)
                return False, self.error
            cfg = self.build_singbox_config(creds, apps, mode)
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
            "config": {"apps": apps, "mode": cfg.get("mode") or "include", "auto_start": bool(cfg.get("auto_start"))},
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
            "creds_present": self.creds_path.is_file(),
        }
