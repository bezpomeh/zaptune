# -*- coding: utf-8 -*-
"""ZapTune: управление DNS (как в официальном Zapret GUI).

Возможности:
  * выбор DNS-провайдера из system/dns_provider_addresses.json или свои серверы;
  * запись DNS активным сетевым адаптерам через netsh + сброс кэша DNS;
  * сохранение прежних настроек и восстановление;
  * шифрованный режим: локальный dnscrypt-proxy (DoH) на 127.0.0.1:53 / [::1]:53,
    адаптерам прописывается 127.0.0.1 (IPv4) и ::1 (IPv6).

Требует прав администратора для применения (кроме режима симуляции).
"""
from __future__ import annotations

import base64
import json
import os
import socket
import struct
import subprocess
import threading
import time
from pathlib import Path

SYSTEM_PROVIDER = "__system__"
SYSTEM_PROVIDER_LABEL = "DNS провайдера (авто)"
DEFAULT_PROVIDER = SYSTEM_PROVIDER

# Провайдеры, для которых мы умеем шифрованный режим (DoH через dnscrypt-proxy).
# provider -> (internal_id, bootstrap_ip, doh_hostname)
DOH_PROVIDERS = {
    "AdGuard": ("adguard", "94.140.14.14", "dns.adguard-dns.com"),
    "AdGuard Семейный": ("adguard_family", "94.140.14.15", "family.adguard-dns.com"),
    "Cloudflare": ("cloudflare", "1.1.1.1", "cloudflare-dns.com"),
    "Google DNS": ("google", "8.8.8.8", "dns.google"),
    "Quad9": ("quad9", "9.9.9.9", "dns.quad9.net"),
    "OpenDNS": ("opendns", "208.67.222.222", "doh.opendns.com"),
}

# Популярные и рабочие DNS-провайдеры, которые показываем в списке (порядок важен).
# Остальные записи из dns_provider_addresses.json скрыты; если пользователь уже выбрал
# такого провайдера в старой версии, он остаётся в списке и продолжает работать.
CURATED_PROVIDERS = [
    "AdGuard",
    "AdGuard Семейный",
    "Cloudflare",
    "Google DNS",
    "Quad9",
    "OpenDNS",
    "Яндекс DNS",
    "Comss DNS",
    "Dns.SB",
    "Control D",
]
EXTRA_PROVIDERS = {
    "Cloudflare": ["1.1.1.1", "1.0.0.1"],
}

_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def _lp(b: bytes) -> bytes:
    return struct.pack("<B", len(b)) + b


def make_doh_stamp(addr: str, host: str, path: str = "/dns-query") -> str:
    """sdns://-stamp для DoH-сервера (формат dnscrypt-proxy)."""
    data = b"\x02" + struct.pack("<Q", 0) + _lp(addr.encode()) + _lp(b"") + _lp(host.encode()) + _lp(path.encode())
    return "sdns://" + base64.urlsafe_b64encode(data).decode().rstrip("=")


def _dns_udp_query(name: str, server: str = "127.0.0.1", port: int = 53, timeout: float = 2.0):
    """Простейший A-запрос по UDP; возвращает (ok, ms, ip_or_error)."""
    tid = os.urandom(2)
    q = tid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    for part in name.rstrip(".").split("."):
        q += _lp(part.encode("idna"))
    q += b"\x00\x00\x01\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t0 = time.perf_counter()
    try:
        s.sendto(q, (server, port))
        data, _ = s.recvfrom(2048)
        ms = round((time.perf_counter() - t0) * 1000, 1)
        if len(data) < 12 or data[:2] != tid:
            return False, ms, "несовпадение ответа"
        rcode = data[3] & 0x0F
        if rcode != 0:
            return False, ms, f"rcode={rcode}"
        return True, ms, ""
    except Exception as e:  # noqa: BLE001
        return False, None, f"{type(e).__name__}: {e}"
    finally:
        try:
            s.close()
        except Exception:
            pass


def _validate_ip(ip: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(str(ip).strip())
        return True
    except Exception:
        return False


_PS_READ_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$all = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })
$hw = @($all | Where-Object { $_.HardwareInterface })
$use = if ($hw.Count -gt 0) { $hw } else { $all }
$dns = @(Get-DnsClientServerAddress)
$result = @()
foreach ($a in $use) {
  $v4 = @($dns | Where-Object { $_.InterfaceIndex -eq $a.InterfaceIndex -and $_.AddressFamily -eq 2 } | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ })
  $v6 = @($dns | Where-Object { $_.InterfaceIndex -eq $a.InterfaceIndex -and $_.AddressFamily -eq 23 } | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ })
  $i4 = Get-NetIPInterface -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv4
  $i6 = Get-NetIPInterface -InterfaceIndex $a.InterfaceIndex -AddressFamily IPv6
  $result += [pscustomobject]@{
    index = [int]$a.InterfaceIndex
    alias = [string]$a.Name
    description = [string]$a.InterfaceDescription
    v4 = @($v4)
    v6 = @($v6)
    dhcp4 = ($i4.Dhcp -eq 'Enabled')
    dhcp6 = ($i6.Dhcp -eq 'Enabled')
  }
}
ConvertTo-Json -InputObject @($result) -Depth 4 -Compress
"""


class DnsManager:
    def __init__(self, zapret_dir: Path, data_dir: Path, log_cb=None, simulate: bool = False):
        self.zapret_dir = Path(zapret_dir)
        self.data_dir = Path(data_dir)
        self.cfg_path = self.data_dir / "dns.json"
        self.dnscrypt_dir = self.data_dir / "dnscrypt"
        self.dnscrypt_log = self.dnscrypt_dir / "dnscrypt-proxy.log"
        self.dnscrypt_exe = self.zapret_dir / "exe" / "dnscrypt-proxy.exe"
        self.providers_path = self.zapret_dir / "system" / "dns_provider_addresses.json"
        self.log_cb = log_cb or (lambda level, msg: None)
        self.simulate = simulate
        self.lock = threading.RLock()
        self.applying = False
        self.config = {
            "provider": DEFAULT_PROVIDER,
            "custom_servers": [],
            "encrypted": False,
            "auto_apply": True,   # выбранный DNS сохраняется и применяется при каждом запуске (в т.ч. после перезагрузки)
            "saved_previous": None,
        }
        self.providers: dict = {}
        self.adapters: list = []
        self.dnscrypt_proc = None
        self.dnscrypt_provider = ""
        self.last_result = ""
        self.last_error = ""
        self.last_check_ms = None
        self._load()
        self._load_providers()
        # В боевом режиме чтение адаптеров через PowerShell занимает 2–5 с на слабых ПК:
        # не блокируем запуск окна, refresh() выполняется в фоне из Engine.start().
        # В симуляции refresh() дешёвый и нужен тестам/UI сразу.
        if self.simulate:
            self.refresh()

    # ---------- persistence ----------
    def _load(self):
        changed = False
        try:
            if self.cfg_path.is_file():
                data = json.loads(self.cfg_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    for k in list(self.config):
                        if k in data:
                            self.config[k] = data[k]
        except Exception:
            pass
        if not isinstance(self.config.get("custom_servers"), list):
            self.config["custom_servers"] = []
        # автоприменение выбранного DNS всегда включено (переключателя в UI больше нет)
        if self.config.get("auto_apply") is not True:
            self.config["auto_apply"] = True
            changed = True
        # миграция старых настроек: если DNS через ZapTune ещё не менялся (или был
        # возвращён кнопкой «Вернуть прежние»), выбором по умолчанию считаем DNS провайдера
        if (not self.config.get("saved_previous") and not self.config.get("encrypted")
                and self.config.get("provider") != SYSTEM_PROVIDER):
            self.config["provider"] = SYSTEM_PROVIDER
            changed = True
        if changed:
            self._save()

    def _save(self):
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            tmp = self.cfg_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.config, ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(tmp, self.cfg_path)
        except Exception:
            pass

    # ---------- providers ----------
    def _load_providers(self):
        try:
            data = json.loads(self.providers_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                data = {}
        except Exception:
            data = {}
        raw = {str(k): [str(x) for x in v if _validate_ip(x)] for k, v in data.items() if isinstance(v, list)}
        curated = {}
        for name in CURATED_PROVIDERS:
            addrs = raw.get(name) or EXTRA_PROVIDERS.get(name) or []
            addrs = [x for x in addrs if _validate_ip(x)]
            if addrs:
                curated[name] = addrs
        # уже выбранный в старой версии провайдер (даже если он скрыт из общего списка)
        # оставляем доступным, чтобы его DNS продолжал применяться после обновления
        cur = self.config.get("provider")
        if cur and cur not in (SYSTEM_PROVIDER, "__custom__") and cur not in curated and raw.get(cur):
            curated[cur] = list(raw[cur])
        self.providers = curated
        if self.config.get("provider") not in self.providers and self.config.get("provider") not in (SYSTEM_PROVIDER, "__custom__"):
            self.config["provider"] = DEFAULT_PROVIDER

    def reload_providers(self):
        self._load_providers()
        return True, ""

    def update_config(self, patch: dict):
        if not isinstance(patch, dict):
            return False, "Некорректные данные"
        with self.lock:
            # выбранный DNS всегда сохраняется и применяется автоматически
            self.config["auto_apply"] = True
            self._save()
        return True, ""

    def provider_names(self) -> list:
        return list(self.providers.keys())

    @staticmethod
    def _provider_label(prov: str) -> str:
        if prov == SYSTEM_PROVIDER:
            return SYSTEM_PROVIDER_LABEL
        if prov == "__custom__":
            return "свои серверы"
        return str(prov or "")

    def managed(self) -> bool:
        """Нужно ли ZapTune автоматически поддерживать выбранный DNS (не режим «DNS провайдера»)."""
        with self.lock:
            return self.config.get("provider") != SYSTEM_PROVIDER or bool(self.config.get("encrypted"))

    # ---------- adapters ----------
    @staticmethod
    def _ps_json(script: str, timeout: int = 25):
        enc = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        p = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, creationflags=_CREATE_NO_WINDOW,
        )
        out = p.stdout.decode("utf-8", "replace").strip()
        raw = p.stderr.decode("utf-8", "replace").strip()
        if not out:
            if raw:
                raise RuntimeError(raw.splitlines()[0][:200])
            return []
        obj = json.loads(out)
        if isinstance(obj, dict):
            obj = [obj]
        return obj or []

    def _read_adapters_real(self) -> list:
        items = self._ps_json(_PS_READ_SCRIPT)
        out = []
        for it in items:
            if not isinstance(it, dict):
                continue
            try:
                out.append({
                    "index": int(it.get("index")),
                    "alias": str(it.get("alias") or ""),
                    "description": str(it.get("description") or ""),
                    "v4": [str(x) for x in (it.get("v4") or [])],
                    "v6": [str(x) for x in (it.get("v6") or [])],
                    "dhcp4": bool(it.get("dhcp4")),
                    "dhcp6": bool(it.get("dhcp6")),
                })
            except Exception:
                continue
        return out

    def refresh(self):
        """Перечитать текущие DNS активных адаптеров и состояние dnscrypt-proxy."""
        if self.simulate:
            with self.lock:
                if not self.adapters:
                    enc = bool(self.config.get("encrypted"))
                    sys_prov = self.config.get("provider") == SYSTEM_PROVIDER and not enc
                    self.adapters = [{
                        "index": 5, "alias": "Ethernet", "description": "Realtek PCIe GbE (симуляция)",
                        "v4": ["127.0.0.1"] if enc else (["192.168.0.1"] if sys_prov else list(self._plain_servers())),
                        "v6": ["::1"] if enc else [],
                        "dhcp4": True, "dhcp6": True,
                    }]
                self._probe_resolution()
            return True, ""
        try:
            adapters = self._read_adapters_real()
            with self.lock:
                self.adapters = adapters
                self.last_error = ""
            self._probe_resolution()
            return True, ""
        except Exception as e:  # noqa: BLE001
            with self.lock:
                self.last_error = f"Не удалось прочитать DNS адаптеров: {e}"
            return False, self.last_error

    # ---------- netsh ----------
    @staticmethod
    def _decode(raw: bytes) -> str:
        if not raw:
            return ""
        for enc in ("utf-8", "oem", "cp1251"):
            try:
                return raw.decode(enc).strip()
            except Exception:
                continue
        return raw.decode("utf-8", "replace").strip()

    @classmethod
    def _netsh(cls, *args, timeout: int = 15):
        p = subprocess.run(["netsh", *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           timeout=timeout, creationflags=_CREATE_NO_WINDOW)
        return p.returncode, cls._decode(p.stdout or b"")

    def _set_adapter(self, alias: str, family: str, servers: list, dhcp_reset: bool = False):
        """family: 'ipv4' | 'ipv6'."""
        if dhcp_reset or not servers:
            return self._netsh("interface", family, "set", "dnsservers", f"name={alias}", "source=dhcp")
        rc, out = self._netsh("interface", family, "set", "dnsservers", f"name={alias}", "source=static",
                              f"address={servers[0]}", "register=primary", "validate=no")
        if rc != 0:
            return rc, out
        for i, ip in enumerate(servers[1:], start=2):
            rc, out = self._netsh("interface", family, "add", "dnsservers", f"name={alias}",
                                  f"address={ip}", f"index={i}", "validate=no")
            if rc != 0:
                return rc, out
        return 0, out

    def _clear_cache(self):
        try:
            self._ps_json("Clear-DnsClientCache; 'ok'", timeout=20)
        except Exception:
            pass
        try:
            subprocess.run(["ipconfig", "/flushdns"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=15, creationflags=_CREATE_NO_WINDOW)
        except Exception:
            pass

    def _probe_resolution(self):
        try:
            t0 = time.perf_counter()
            infos = socket.getaddrinfo("example.com", 443, socket.AF_INET, socket.SOCK_STREAM)
            self.last_check_ms = round((time.perf_counter() - t0) * 1000, 1)
            return bool(infos), (infos[0][4][0] if infos else "")
        except Exception as e:  # noqa: BLE001
            self.last_check_ms = None
            return False, str(e)[:120]

    # ---------- plain servers ----------
    def _plain_servers(self) -> list:
        prov = self.config.get("provider")
        if prov == SYSTEM_PROVIDER:
            return []
        if prov == "__custom__":
            return [str(x).strip() for x in self.config.get("custom_servers") or [] if _validate_ip(str(x).strip())]
        return list(self.providers.get(prov or "", []))

    # ---------- dnscrypt-proxy ----------
    def _build_dnscrypt_toml(self, provider: str) -> str:
        pid, ip, host = DOH_PROVIDERS[provider]
        stamp = make_doh_stamp(ip, host)
        return f"""# Сгенерировано ZapTune — не редактируйте вручную
listen_addresses = ['127.0.0.1:53', '[::1]:53']
max_clients = 250
ipv4_servers = true
ipv6_servers = false
dnscrypt_servers = false
doh_servers = true
odoh_servers = false
require_dnssec = false
require_nolog = false
require_nofilter = false
force_tcp = false
timeout = 5000
keepalive = 30
cert_refresh_delay = 240
bootstrap_resolvers = ['208.67.222.222:53', '1.1.1.1:53', '9.9.9.9:53']
ignore_system_dns = true
netprobe_timeout = 0
netprobe_address = '208.67.222.222:53'
log_level = 2
log_file = 'dnscrypt-proxy.log'
use_syslog = false
cache = true
cache_size = 4096
cache_min_ttl = 2400
cache_max_ttl = 86400

[static]
  [static.'{pid}']
  stamp = '{stamp}'
"""

    def _dnscrypt_alive(self) -> bool:
        return self.dnscrypt_proc is not None and self.dnscrypt_proc.poll() is None

    def dnscrypt_log_tail(self, n: int = 40) -> list:
        try:
            if not self.dnscrypt_log.is_file():
                return []
            with open(self.dnscrypt_log, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 30000))
                raw = f.read().decode("utf-8", "replace")
            return [ln.rstrip() for ln in raw.splitlines() if ln.strip()][-n:]
        except Exception:
            return []

    def _stop_dnscrypt(self, quiet: bool = False):
        proc = self.dnscrypt_proc
        self.dnscrypt_proc = None
        self.dnscrypt_provider = ""
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                try:
                    proc.wait(timeout=2.5)
                except Exception:
                    proc.kill()
            except Exception:
                pass
            if not quiet:
                self.log_cb("info", "DNS: dnscrypt-proxy остановлен")

    def _start_dnscrypt(self, provider: str):
        """Запустить dnscrypt-proxy для DoH-провайдера; вернуть (ok, err)."""
        if provider not in DOH_PROVIDERS:
            return False, "Шифрованный режим поддерживается для: " + ", ".join(DOH_PROVIDERS.keys())
        if self._dnscrypt_alive() and self.dnscrypt_provider == provider:
            return True, ""
        if not self.dnscrypt_exe.is_file():
            return False, f"Не найден {self.dnscrypt_exe}"
        # если на 53 порту уже кто-то слушает и это не наш процесс — будет ошибка bind
        self._stop_dnscrypt(quiet=True)
        self.dnscrypt_dir.mkdir(parents=True, exist_ok=True)
        toml = self.dnscrypt_dir / "dnscrypt-proxy.toml"
        toml.write_text(self._build_dnscrypt_toml(provider), encoding="utf-8")
        try:
            # обнуляем лог, чтобы ожидание готовности читало свежие записи
            (self.dnscrypt_dir / "dnscrypt-proxy.log").write_bytes(b"")
        except Exception:
            pass
        try:
            outf = open(self.dnscrypt_dir / "dnscrypt-stdout.log", "wb")
        except Exception:
            outf = subprocess.DEVNULL
        try:
            proc = subprocess.Popen([str(self.dnscrypt_exe), "-config", str(toml)], cwd=str(self.dnscrypt_dir),
                                    stdout=outf, stderr=subprocess.STDOUT, creationflags=_CREATE_NO_WINDOW)
        except Exception as e:  # noqa: BLE001
            if outf is not subprocess.DEVNULL:
                outf.close()
            return False, f"Не удалось запустить dnscrypt-proxy: {e}"
        finally:
            try:
                if outf is not subprocess.DEVNULL:
                    outf.close()
            except Exception:
                pass
        self.dnscrypt_proc = proc
        self.dnscrypt_provider = provider
        deadline = time.time() + 12.0
        while time.time() < deadline:
            if proc.poll() is not None:
                tail = " | ".join(self.dnscrypt_log_tail(3))
                self.dnscrypt_proc = None
                self.dnscrypt_provider = ""
                return False, "dnscrypt-proxy завершился с ошибкой" + (f": {tail[:220]}" if tail else f" (код {proc.returncode})")
            ok, _ms, _err = _dns_udp_query("example.com", "127.0.0.1", 53, timeout=1.0)
            if ok:
                self.log_cb("ok", f"DNS: dnscrypt-proxy запущен (DoH {provider}) на 127.0.0.1:53 / [::1]:53")
                return True, ""
            time.sleep(0.35)
        self._stop_dnscrypt(quiet=True)
        return False, "dnscrypt-proxy не ответил за 12 с (проверьте журнал dnscrypt-proxy.log)"

    # ---------- apply / restore ----------
    def _validate_servers(self, servers) -> tuple:
        out = []
        for s in servers or []:
            s = str(s).strip()
            if not s:
                continue
            if not _validate_ip(s):
                return [], f"Некорректный IP-адрес DNS: {s}"
            if s not in out:
                out.append(s)
        return out, ""

    def apply_dns(self, provider=None, custom_servers=None, encrypted=None):
        """Применить DNS для активных адаптеров. Возвращает (ok, err)."""
        with self.lock:
            if self.applying:
                return False, "Применение DNS уже выполняется"
            self.applying = True
            self.last_error = ""
        try:
            ok, err = self._apply_dns_inner(provider, custom_servers, encrypted)
            if not ok:
                with self.lock:
                    self.last_error = err
            return ok, err
        finally:
            with self.lock:
                self.applying = False
            self.refresh()

    def _apply_dns_inner(self, provider, custom_servers, encrypted):
        cfg = self.config
        prov = cfg.get("provider") if provider is None else str(provider)
        enc = bool(cfg.get("encrypted")) if encrypted is None else bool(encrypted)
        custom = cfg.get("custom_servers") if custom_servers is None else custom_servers
        custom_list, cerr = self._validate_servers(custom)
        if cerr:
            return False, cerr
        if prov == SYSTEM_PROVIDER:
            enc = False
            plain_servers = []
        elif prov == "__custom__":
            plain_servers = custom_list
            if not plain_servers and not enc:
                return False, "Укажите хотя бы один DNS-сервер (IPv4/IPv6)"
        else:
            if prov not in self.providers:
                return False, f"Провайдер «{prov}» не найден в списке"
            plain_servers = list(self.providers.get(prov) or [])
        if enc and prov not in DOH_PROVIDERS:
            return False, "Шифрованный DNS доступен для провайдеров: " + ", ".join(DOH_PROVIDERS.keys())

        self.log_cb("info", f"DNS: применение {self._provider_label(prov)} "
                            f"(шифрованный режим: {'да' if enc else 'нет'})")
        if self.simulate:
            if prov == SYSTEM_PROVIDER:
                adapters = [{"index": 5, "alias": "Ethernet", "description": "Realtek PCIe GbE (симуляция)",
                             "v4": ["192.168.0.1"], "v6": [], "dhcp4": True, "dhcp6": True}]
            else:
                adapters = [{"index": 5, "alias": "Ethernet", "description": "Realtek PCIe GbE (симуляция)",
                             "v4": ["127.0.0.1"] if enc else plain_servers[:2], "v6": ["::1"] if enc else [],
                             "dhcp4": True, "dhcp6": True}]
            with self.lock:
                if prov == SYSTEM_PROVIDER:
                    cfg.update({"provider": prov, "custom_servers": custom_list, "encrypted": False,
                                "auto_apply": True, "saved_previous": None})
                else:
                    if not cfg.get("saved_previous"):
                        cfg["saved_previous"] = {
                            "adapters": [{"index": 5, "alias": "Ethernet", "description": "Realtek PCIe GbE (симуляция)",
                                          "v4": ["208.67.222.222", "208.67.220.220"], "v6": [],
                                          "dhcp4": True, "dhcp6": True}],
                            "at": time.time(), "was_encrypted": enc,
                        }
                    cfg.update({"provider": prov, "custom_servers": custom_list, "encrypted": enc, "auto_apply": True})
                self.adapters = adapters
                self.dnscrypt_provider = prov if (enc and prov != SYSTEM_PROVIDER) else ""
                target = (SYSTEM_PROVIDER_LABEL if prov == SYSTEM_PROVIDER
                          else ("127.0.0.1 / ::1" if enc else ", ".join(plain_servers)))
                self.last_result = "применено (симуляция): " + target
                self._save()
            self.log_cb("ok", "DNS: " + self.last_result)
            return True, ""

        # 1. адаптеры
        try:
            adapters = self._read_adapters_real()
        except Exception as e:  # noqa: BLE001
            return False, f"Не удалось получить список адаптеров: {e}"
        if not adapters:
            return False, "Не найдено активных сетевых адаптеров"
        # DNS провайдера: вернуть адаптерам автоматический DNS (DHCP)
        if prov == SYSTEM_PROVIDER:
            modified = []
            try:
                for a in adapters:
                    alias = a["alias"]
                    self.log_cb("info", f"DNS: адаптер «{alias}» → DNS провайдера (авто, DHCP)")
                    rc, out = self._set_adapter(alias, "ipv4", [], dhcp_reset=True)
                    if rc != 0:
                        raise RuntimeError(f"netsh ipv4 «{alias}»: {out[:160] or 'код ' + str(rc)}")
                    modified.append(a)
                    rc, out = self._set_adapter(alias, "ipv6", [], dhcp_reset=True)
                    if rc != 0:
                        # IPv6 на адаптере может быть отключён — для IPv4 это не критично
                        self.log_cb("warn", f"DNS: не удалось вернуть IPv6-DNS адаптеру «{alias}» на DHCP: {out[:120] or rc}")
            except Exception as e:  # noqa: BLE001
                # откат уже изменённых адаптеров
                for a in modified:
                    try:
                        self._set_adapter(a["alias"], "ipv4", a.get("v4") or [], dhcp_reset=bool(a.get("dhcp4")))
                        self._set_adapter(a["alias"], "ipv6", a.get("v6") or [], dhcp_reset=bool(a.get("dhcp6")))
                    except Exception:
                        pass
                msg = str(e)
                low = msg.lower()
                if "повышени" in low or "access is denied" in low or "отказано в доступе" in low or "elevation" in low:
                    err = "Нужны права администратора для изменения DNS — запустите ZapTune от имени администратора (ZapTune.exe) и повторите."
                else:
                    err = f"Не удалось применить DNS: {msg}"
                self.log_cb("err", "DNS: " + err)
                return False, err
            self._stop_dnscrypt(quiet=True)
            self._clear_cache()
            ok_res, info = self._probe_resolution()
            with self.lock:
                cfg.update({"provider": SYSTEM_PROVIDER, "custom_servers": custom_list, "encrypted": False, "auto_apply": True})
                cfg["saved_previous"] = None
                self._save()
                self.last_result = "DNS провайдера (авто): автоматический DNS (DHCP)" + (
                    f", проверка {self.last_check_ms} мс" if ok_res else f", проверка не прошла: {info}")
            self.log_cb("ok" if ok_res else "warn", "DNS: " + self.last_result)
            return True, ""
        # 2. шифрованный режим: поднять dnscrypt-proxy до переключения адаптеров
        if enc:
            ok, err = self._start_dnscrypt(prov)
            if not ok:
                self.log_cb("err", "DNS: " + err)
                return False, err
            v4_servers, v6_servers = ["127.0.0.1"], ["::1"]
        else:
            v4_servers = [s for s in plain_servers if ":" not in s]
            v6_servers = [s for s in plain_servers if ":" in s]
            if not v4_servers and not v6_servers:
                return False, "Нет подходящих DNS-серверов"

        saved = cfg.get("saved_previous")
        saved_adapters = (saved or {}).get("adapters") or []
        saved_by_index = {int(a["index"]): a for a in saved_adapters if "index" in a}
        saved_by_alias = {str(a.get("alias")): a for a in saved_adapters}
        modified = []
        try:
            for a in adapters:
                alias, idx = a["alias"], a["index"]
                if idx not in saved_by_index and alias not in saved_by_alias:
                    saved_adapters.append({
                        "index": idx, "alias": alias, "description": a.get("description", ""),
                        "v4": list(a.get("v4") or []), "v6": list(a.get("v6") or []),
                        "dhcp4": bool(a.get("dhcp4")), "dhcp6": bool(a.get("dhcp6")),
                    })
                    saved_by_index[idx] = saved_adapters[-1]
                if v4_servers:
                    self.log_cb("info", f"DNS: запись DNS адаптеру «{alias}»: {', '.join(v4_servers)}")
                    rc, out = self._set_adapter(alias, "ipv4", v4_servers)
                    if rc != 0:
                        raise RuntimeError(f"netsh ipv4 «{alias}»: {out[:160] or 'код ' + str(rc)}")
                if v6_servers:
                    rc, out = self._set_adapter(alias, "ipv6", v6_servers)
                    if rc != 0:
                        raise RuntimeError(f"netsh ipv6 «{alias}»: {out[:160] or 'код ' + str(rc)}")
                modified.append(a)
        except Exception as e:  # noqa: BLE001
            # откат уже изменённых адаптеров
            for a in modified:
                prev = saved_by_index.get(a["index"]) or saved_by_alias.get(a["alias"])
                if prev:
                    try:
                        self._set_adapter(a["alias"], "ipv4", prev.get("v4") or [], dhcp_reset=bool(prev.get("dhcp4")))
                        self._set_adapter(a["alias"], "ipv6", prev.get("v6") or [], dhcp_reset=bool(prev.get("dhcp6")))
                    except Exception:
                        pass
            if enc:
                self._stop_dnscrypt(quiet=True)
            msg = str(e)
            low = msg.lower()
            if "повышени" in low or "access is denied" in low or "отказано в доступе" in low or "elevation" in low:
                err = "Нужны права администратора для изменения DNS — запустите ZapTune от имени администратора (ZapTune.exe) и повторите."
            else:
                err = f"Не удалось применить DNS: {msg}"
            self.log_cb("err", "DNS: " + err)
            return False, err
        # 3. кэш и проверка
        self._clear_cache()
        self.log_cb("info", "DNS: очистка кэша DNS")
        if not enc:
            self._stop_dnscrypt(quiet=True)
        ok_res, info = self._probe_resolution()
        if not saved:
            cfg["saved_previous"] = {"adapters": saved_adapters, "at": time.time(), "was_encrypted": bool(enc)}
        with self.lock:
            # успешно применённый DNS сохраняется и автоматически применяется при запуске/после перезагрузки
            cfg.update({"provider": prov, "custom_servers": custom_list, "encrypted": enc, "auto_apply": True})
            self._save()
            target = ("127.0.0.1 / ::1 (DoH " + prov + ")") if enc else ", ".join(v4_servers + v6_servers)
            self.last_result = f"применено: {target}" + (f", проверка {self.last_check_ms} мс" if ok_res else f", проверка не прошла: {info}")
        self.log_cb("ok" if ok_res else "warn", "DNS: " + self.last_result)
        return True, ""

    def restore_dns(self):
        """Вернуть DNS провайдера (авто/DHCP) — то же, что выбрать «DNS провайдера (авто)» в списке."""
        return self.apply_dns(provider=SYSTEM_PROVIDER, encrypted=False)

    def restore_on_exit(self):
        """Восстановить прежние DNS при выходе из ZapTune (шифрованный режим), НЕ выключая сохранение:
        выбранные provider/encrypted остаются в dns.json и применятся при следующем запуске."""
        with self.lock:
            if self.applying:
                return False, "Применение DNS уже выполняется"
            self.applying = True
        try:
            return self._restore_inner(keep_auto=True)
        finally:
            with self.lock:
                self.applying = False
            self.refresh()

    def _restore_inner(self, keep_auto: bool = False):
        cfg = self.config
        saved = cfg.get("saved_previous")
        if not saved or not saved.get("adapters"):
            return False, "Прежние настройки DNS не сохранены — восстанавливать нечего"
        if self.simulate:
            with self.lock:
                self.adapters = [{"index": 5, "alias": "Ethernet", "description": "Realtek PCIe GbE (симуляция)",
                                  "v4": ["208.67.222.222", "208.67.220.220"], "v6": [], "dhcp4": True, "dhcp6": True}]
                self.dnscrypt_provider = ""
                if not keep_auto:
                    cfg["encrypted"] = False
                    cfg["provider"] = SYSTEM_PROVIDER
                cfg["saved_previous"] = None
                self.last_result = "прежние DNS восстановлены (симуляция)" + (" — настройки сохранены" if keep_auto else "")
                self._save()
            self.log_cb("ok", "DNS: " + self.last_result)
            return True, ""
        try:
            current = {a["index"]: a for a in self._read_adapters_real()}
        except Exception:  # noqa: BLE001
            current = {}
        errors = []
        for prev in saved.get("adapters") or []:
            alias = str(prev.get("alias") or "")
            cur = current.get(prev.get("index")) or next((a for a in current.values() if a.get("alias") == alias), None)
            if not alias:
                continue
            if cur:
                alias = cur.get("alias") or alias
            self.log_cb("info", f"DNS: восстановление прежних настроек адаптера «{alias}»")
            rc, out = self._set_adapter(alias, "ipv4", prev.get("v4") or [], dhcp_reset=bool(prev.get("dhcp4")))
            if rc != 0:
                errors.append(f"ipv4 «{alias}»: {out[:80] or rc}")
            rc, out = self._set_adapter(alias, "ipv6", prev.get("v6") or [], dhcp_reset=bool(prev.get("dhcp6")))
            if rc != 0:
                errors.append(f"ipv6 «{alias}»: {out[:80] or rc}")
        if errors:
            joined = "; ".join(errors)
            low = joined.lower()
            if "повышени" in low or "access is denied" in low or "отказано в доступе" in low or "elevation" in low:
                err = "Нужны права администратора для изменения DNS — запустите ZapTune от имени администратора и повторите."
            else:
                err = "Не удалось восстановить DNS: " + joined
            self.log_cb("err", "DNS: " + err)
            return False, err
        self._stop_dnscrypt(quiet=True)
        self._clear_cache()
        with self.lock:
            cfg["saved_previous"] = None
            if not keep_auto:
                cfg["encrypted"] = False
                cfg["provider"] = SYSTEM_PROVIDER
            self._save()
            self.last_result = "прежние DNS восстановлены" + (" (настройки сохранены до следующего запуска)" if keep_auto else "")
        self.log_cb("ok", "DNS: " + self.last_result)
        return True, ""

    def ensure_applied(self):
        """Автоприменение сохранённого DNS при старте ZapTune (режим «DNS провайдера» ничего не меняет)."""
        with self.lock:
            prov = self.config.get("provider")
            enc = bool(self.config.get("encrypted"))
        if prov == SYSTEM_PROVIDER and not enc:
            return True, ""
        if self.simulate:
            return True, ""
        ok, err = self.apply_dns()
        if not ok:
            self.log_cb("warn", "DNS: автоприменение не удалось — " + err)
        return ok, err

    def _desired_lists(self) -> tuple:
        """Какие DNS (v4, v6) должны стоять на адаптерах согласно настройкам."""
        with self.lock:
            prov = self.config.get("provider")
            enc = bool(self.config.get("encrypted"))
            custom = list(self.config.get("custom_servers") or [])
        if prov == SYSTEM_PROVIDER and not enc:
            return [], []
        if enc:
            return ["127.0.0.1"], ["::1"]
        if prov == "__custom__":
            plain = [str(x).strip() for x in custom if _validate_ip(str(x).strip())]
        else:
            plain = list(self.providers.get(prov or "", []))
        return [s for s in plain if ":" not in s], [s for s in plain if ":" in s]

    def is_applied(self, refresh: bool = False) -> bool:
        """DNS из настроек реально прописан на активных адаптерах (и DoH-резолвер жив)?

        Нужно для наблюдения после перезагрузки/смены сети/сброса DNS: если Windows или VPN
        вернули адаптерам другие DNS, ZapTune применяет сохранённые снова.
        """
        with self.lock:
            prov = self.config.get("provider")
            enc = bool(self.config.get("encrypted"))
            saved = self.config.get("saved_previous")
            saved_adapters = list((saved or {}).get("adapters") or [])
        if prov == SYSTEM_PROVIDER and not enc:
            return True
        if not saved or not saved_adapters:
            return False
        if enc and not self._dnscrypt_alive():
            return False
        v4, v6 = self._desired_lists()
        if not v4 and not v6:
            return False
        if self.simulate:
            return True
        if refresh:
            try:
                ok_r, _err = self.refresh()
            except Exception:  # noqa: BLE001
                ok_r = False
            if not ok_r:
                return False
        with self.lock:
            adapters = [dict(a) for a in self.adapters]
        if not adapters:
            return False
        checked = 0
        for a in adapters:
            idx, alias = a.get("index"), str(a.get("alias") or "")
            hit = any((s.get("index") == idx and idx is not None)
                      or (str(s.get("alias") or "") == alias and alias) for s in saved_adapters)
            if not hit:
                continue
            checked += 1
            cur4 = [str(x) for x in (a.get("v4") or [])]
            cur6 = [str(x) for x in (a.get("v6") or [])]
            if v4 and cur4[:len(v4)] != v4:
                return False
            if v6 and cur6[:len(v6)] != v6:
                return False
        return checked > 0

    @staticmethod
    def net_signature() -> str:
        """Дешёвая подпись активной сети (интерфейсы в состоянии up и их IPv4-адреса)."""
        try:
            import psutil
        except Exception:
            return ""
        try:
            parts = []
            stats = psutil.net_if_stats()
            for name, addrs in psutil.net_if_addrs().items():
                st = stats.get(name)
                if st is not None and not st.isup:
                    continue
                for x in addrs:
                    fam = getattr(x, "family", None)
                    if fam == socket.AF_INET and x.address and not x.address.startswith("169.254."):
                        parts.append(f"{name}:{x.address}")
            return "|".join(sorted(parts))
        except Exception:
            return ""

    # ---------- snapshot ----------
    def snapshot(self) -> dict:
        with self.lock:
            cfg = dict(self.config)
            adapters = [dict(a) for a in self.adapters]
            dnscrypt_running = bool(self._dnscrypt_alive()) or (self.simulate and bool(self.dnscrypt_provider))
            return {
                "config": {
                    "provider": cfg.get("provider"),
                    "custom_servers": list(cfg.get("custom_servers") or []),
                    "encrypted": bool(cfg.get("encrypted")),
                    "auto_apply": bool(cfg.get("auto_apply")),
                },
                "has_saved": bool(cfg.get("saved_previous")),
                "default_provider": SYSTEM_PROVIDER,
                "providers": [
                    {"name": SYSTEM_PROVIDER, "label": SYSTEM_PROVIDER_LABEL,
                     "addresses": [], "doh": False, "system": True},
                ] + [{"name": n, "addresses": list(self.providers[n]),
                      "doh": n in DOH_PROVIDERS} for n in self.provider_names()],
                "doh_providers": list(DOH_PROVIDERS.keys()),
                "adapters": adapters,
                "dnscrypt": {"running": dnscrypt_running, "provider": self.dnscrypt_provider,
                             "exe_present": self.dnscrypt_exe.is_file(),
                             "log_tail": self.dnscrypt_log_tail(40)},
                "applying": self.applying,
                "error": self.last_error,
                "result": self.last_result,
                "check_ms": self.last_check_ms,
            }
