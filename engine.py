# -*- coding: utf-8 -*-
"""ZapTune engine: управление winws2, проверки, автоподбор и фоновый мониторинг."""
from __future__ import annotations

import base64
import copy
import ctypes
import hashlib
import json
import os
import random
import re
import shutil
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import orch
import orchestra
try:
    import analytics as _analytics_mod
except Exception:  # pragma: no cover
    _analytics_mod = None

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

APP_VERSION = "1.7.8"
FROZEN = bool(getattr(sys, "frozen", False))


def _pick_data_dir() -> Path:
    env = os.environ.get("ZAPTUNE_DATA_DIR")
    if env:
        return Path(env)
    if FROZEN:
        exe_dir = Path(sys.executable).resolve().parent
        # Установленная версия (C:\ZapTune): всё храним рядом с exe, если папка доступна на запись,
        # иначе — в %LOCALAPPDATA%\ZapTune.
        cand = exe_dir / "data"
        try:
            cand.mkdir(parents=True, exist_ok=True)
            probe = cand / ".write_test"
            probe.write_text("ok", encoding="ascii")
            probe.unlink()
            # одноразовый переезд данных из старой версии (хранила их в %LOCALAPPDATA%\ZapTune)
            try:
                old = Path(os.environ.get("LOCALAPPDATA") or "") / "ZapTune"
                if (old.is_dir() and old.resolve() != cand.resolve()
                        and not (cand / "state.json").is_file() and (old / "state.json").is_file()):
                    for item in old.iterdir():
                        dst = cand / item.name
                        if dst.exists():
                            continue
                        try:
                            if item.is_dir():
                                shutil.copytree(item, dst)
                            elif item.is_file():
                                shutil.copy2(item, dst)
                        except Exception:
                            pass
            except Exception:
                pass
            return cand
        except Exception:
            pass
        return Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local")) / "ZapTune"
    return Path(__file__).resolve().parent / "data"


if FROZEN:
    # PyInstaller (onedir/onefile): ресурсы в _MEIPASS (_internal), данные — рядом с exe или в %LOCALAPPDATA%
    RESOURCE_DIR = Path(getattr(sys, "_MEIPASS", Path(sys.executable).resolve().parent))
    APP_DIR = Path(sys.executable).resolve().parent
else:
    RESOURCE_DIR = Path(__file__).resolve().parent
    APP_DIR = RESOURCE_DIR
STATIC_DIR = RESOURCE_DIR / "static"
PRESETS_DIR = RESOURCE_DIR / "presets"
DATA_DIR = _pick_data_dir()
STATE_FILE = DATA_DIR / "state.json"
CONFIG_DIR = DATA_DIR / "configs"
ICON_PATH = (APP_DIR / "icon.ico") if (APP_DIR / "icon.ico").is_file() else (RESOURCE_DIR / "icon.ico")


def _resolve_zapret_dir() -> Path:
    """Собственный рантайм ZapTune (winws2, lua, lists, bin, пресеты, dnscrypt-proxy).

    ZapTune — самостоятельная программа: используется только своя копия компонентов
    в <папка программы>\\runtime\\zapret (установленная версия) или внутри exe
    (_MEIPASS\\runtime\\zapret). В исходниках без папки runtime — C:\\Zapret\\Dev
    как резервный вариант для разработки.
    """
    if FROZEN:
        cands = [APP_DIR / "runtime" / "zapret", RESOURCE_DIR / "runtime" / "zapret"]
    else:
        here = Path(__file__).resolve().parent
        cands = [here / "runtime" / "zapret", APP_DIR / "runtime" / "zapret"]
    for p in cands:
        if (p / "exe" / "winws2.exe").is_file():
            return p
    if not FROZEN and Path(r"C:\Zapret\Dev\exe\winws2.exe").is_file():
        return Path(r"C:\Zapret\Dev")
    return cands[0]


DEFAULT_ZAPRET_DIR = _resolve_zapret_dir()


# ---------------------------------------------------------------------------
# Автоподбор в изоляции от рабочего движка
# ---------------------------------------------------------------------------
# Рабочий winws2 перехватывает весь трафик через WinDivert. Чтобы автоподбор не прерывал обход,
# кандидаты проверяются отдельными процессами winws2, которые видят только «тестовые» локальные
# порты: пробы автоподбора привязываются к этим портам, а рабочий движок получает
# --wf-raw-filter с их исключением и продолжает обслуживать остальной трафик.
TUNE_PORT_WORKERS = 3
TUNE_PORT_SPAN = 6000
TUNE_WORKER_SPAN = TUNE_PORT_SPAN // TUNE_PORT_WORKERS
TUNE_TEST_DIR = CONFIG_DIR / "tunetest"
_IS_WIN = (os.name == "nt")


def _netsh_dynamic_range(proto: str) -> tuple:
    """Динамический диапазон эфемерных портов Windows (start, end)."""
    if not _IS_WIN:
        return 49152, 65535
    try:
        out = subprocess.run(["netsh", "int", "ipv4", "show", "dynamicport", proto],
                             capture_output=True, timeout=6, creationflags=0x08000000).stdout.decode("cp866", "replace")
        nums = re.findall(r"\d+", out)
        if len(nums) >= 2:
            start, count = int(nums[-2]), int(nums[-1])
            if 1 <= start <= 65535 and 1 <= count <= 65535:
                return start, min(65535, start + count - 1)
    except Exception:
        pass
    return 49152, 65535


def _pick_tune_port_base() -> int:
    """Базовый порт тестовых проб: вне динамических диапазонов TCP и UDP (чтобы не пересечься с обычными соединениями)."""
    try:
        ranges = [_netsh_dynamic_range("tcp"), _netsh_dynamic_range("udp")]
    except Exception:
        ranges = []
    for base in (42000, 41000, 40000, 44000, 30000, 24000, 16000, 8000):
        hi = base + TUNE_PORT_SPAN - 1
        if hi <= 65535 and all(hi < lo or base > rhi for lo, rhi in ranges):
            return base
    return 42000


# Базовый порт определяется запросами netsh (2 подпроцесса, на слабых ПК это заметная
# задержка старта) — вычисляем лениво, только когда реально нужны тестовые порты.
_TUNE_PORT_BASE = None
_TUNE_PORT_LOCK = threading.Lock()


def tune_port_base() -> int:
    global _TUNE_PORT_BASE
    if _TUNE_PORT_BASE is None:
        with _TUNE_PORT_LOCK:
            if _TUNE_PORT_BASE is None:
                _TUNE_PORT_BASE = _pick_tune_port_base()
    return _TUNE_PORT_BASE


def _tune_worker_range(k: int) -> tuple:
    lo = tune_port_base() + k * TUNE_WORKER_SPAN
    return lo, lo + TUNE_WORKER_SPAN - 1


def _tune_wf_excl_expr(lo: int | None = None, hi: int | None = None) -> str:
    """WinDivert-условие «пакет не относится к тестовым портам автоподбора» (--wf-raw-filter)."""
    base = tune_port_base()
    lo = base if lo is None else int(lo)
    hi = (base + TUNE_PORT_SPAN - 1) if hi is None else int(hi)
    return (f"(tcp.SrcPort<{lo}||tcp.SrcPort>{hi}||udp.SrcPort<{lo}||udp.SrcPort>{hi})&&"
            f"(tcp.DstPort<{lo}||tcp.DstPort>{hi}||udp.DstPort<{lo}||udp.DstPort>{hi})")


def _tune_wf_only_expr(lo: int, hi: int) -> str:
    """WinDivert-фильтр тестового winws2: только пакеты тестовых локальных портов [lo..hi].

    UDP 443 (QUIC) исключён — как и в рабочем движке (strip_udp_443_args), иначе тестовые
    HTTP/3-пробы падали бы на стратегиях, которые в реальной работе QUIC не трогают.
    """
    return (f"(outbound&&((tcp&&tcp.SrcPort>={lo}&&tcp.SrcPort<={hi})||"
            f"(udp&&udp.SrcPort>={lo}&&udp.SrcPort<={hi}&&udp.DstPort!=443)))||"
            f"(inbound&&((tcp&&tcp.DstPort>={lo}&&tcp.DstPort<={hi})||"
            f"(udp&&udp.DstPort>={lo}&&udp.DstPort<={hi}&&udp.SrcPort!=443)))")


class _PortRange:
    """Круговой аллокатор локальных портов для проб одного тестового потока."""

    def __init__(self, lo: int, hi: int):
        self.lo, self.hi = int(lo), int(hi)
        self._next = int(lo)
        self._lock = threading.Lock()

    @property
    def size(self) -> int:
        return self.hi - self.lo + 1

    def next(self) -> int:
        with self._lock:
            p = self._next
            self._next = self.lo if p >= self.hi else p + 1
            return p


def _tcp_connect(ip: str, port: int, timeout: float, pr: "_PortRange | None" = None):
    """socket.create_connection с привязкой к локальному порту из диапазона тестов."""
    if pr is None:
        return socket.create_connection((ip, port), timeout=timeout)
    last = None
    for _ in range(min(pr.size, 240)):
        lp = pr.next()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.bind(("", lp))
        except OSError as e:
            last = e
            s.close()
            continue
        try:
            s.connect((ip, port))
            return s
        except Exception:
            s.close()
            raise
    raise last or OSError("нет свободного локального порта для проверки")


def _udp_socket(pr: "_PortRange | None" = None):
    """UDP-сокет, привязанный к локальному порту из диапазона тестов (или обычный)."""
    if pr is None:
        return socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    last = None
    for _ in range(min(pr.size, 240)):
        lp = pr.next()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("", lp))
            return s
        except OSError as e:
            last = e
            s.close()
    raise last or OSError("нет свободного локального UDP-порта для проверки")


def _reserve_udp_port(pr: "_PortRange | None") -> int:
    """Свободный UDP-порт из диапазона (для aioquic local_port); 0 — пусть ОС выберет сама."""
    if pr is None:
        return 0
    for _ in range(min(pr.size, 120)):
        lp = pr.next()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.bind(("", lp))
            s.close()
            return lp
        except OSError:
            s.close()
    return 0


def _strip_quotes(s: str) -> str:
    s = str(s).strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        return s[1:-1]
    return s


def _inject_live_wf_filter(cfg_path: Path) -> Path:
    """Добавить в конфиг рабочего winws2 --wf-raw-filter с исключением тестовых портов автоподбора."""
    p = Path(cfg_path)
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    out = []
    for raw in lines:
        s = raw.strip()
        if not s:
            continue
        if _strip_quotes(s).startswith("--wf-raw-filter="):
            continue
        out.append(s)
    out.append("--wf-raw-filter=" + _tune_wf_excl_expr())
    p.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    return p


def _strip_live_wf_filter(cfg_path: Path) -> Path:
    """Убрать из конфига winws2 добавленный --wf-raw-filter (запасной запуск без изоляции портов)."""
    p = Path(cfg_path)
    lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
    out = []
    for raw in lines:
        s = raw.strip()
        if not s or _strip_quotes(s).startswith("--wf-raw-filter="):
            continue
        out.append(s)
    p.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    return p


_TUNE_FW_LOCK = threading.Lock()
_tune_fw_checked = False


def _tune_firewall_rule_args(exe: str, rule_name: str, proto: str, lo: int, hi: int) -> list:
    """Аргументы netsh для входящего правила брандмауэра под тестовые порты автоподбора."""
    return ["netsh", "advfirewall", "firewall", "add", "rule",
            "name=" + rule_name, "dir=in", "action=allow",
            "program=" + exe, f"localport={int(lo)}-{int(hi)}", "protocol=" + proto,
            "enable=yes", "profile=any"]


def _ensure_tune_firewall_rules(lo: int | None = None, hi: int | None = None) -> bool:
    """Тихо разрешить ZapTune тестовые порты в брандмауэре Windows.

    Пробы автоподбора привязываются к локальным портам 42000–47999, из-за чего Windows Defender
    Firewall показывает запрос «разрешить доступ» (с щитом администратора). ZapTune и так запущен
    с правами администратора, поэтому правило добавляется заранее и без диалога.
    """
    global _tune_fw_checked
    if not _IS_WIN or not FROZEN:
        return False
    if _tune_fw_checked:
        return True
    with _TUNE_FW_LOCK:
        if _tune_fw_checked:
            return True
        try:
            exe = str(Path(sys.executable).resolve())
        except Exception:
            return False
        if not exe or not Path(exe).is_file():
            return False
        base = tune_port_base()
        lo = base if lo is None else int(lo)
        hi = (base + TUNE_PORT_SPAN - 1) if hi is None else int(hi)
        flags = 0x08000000
        ok_all = True
        for rule_name, proto in (("ZapTune autotune TCP", "tcp"), ("ZapTune autotune UDP", "udp")):
            try:
                subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", "name=" + rule_name],
                               capture_output=True, timeout=8, creationflags=flags)
                r = subprocess.run(_tune_firewall_rule_args(exe, rule_name, proto, lo, hi),
                                   capture_output=True, timeout=8, creationflags=flags)
                if r.returncode != 0:
                    ok_all = False
            except Exception:
                ok_all = False
        _tune_fw_checked = ok_all
        return ok_all


def _write_test_config(src_cfg: Path, dst_cfg: Path, lo: int, hi: int) -> Path:
    """Конфиг тестового winws2: все --wf-* заменяются на --wf-raw только для тестовых портов."""
    lines = Path(src_cfg).read_text(encoding="utf-8", errors="replace").splitlines()
    out = []
    for raw in lines:
        s = raw.strip()
        if not s:
            continue
        if _strip_quotes(s).startswith("--wf-"):
            continue
        out.append(s)
    out.append("--wf-raw=" + _tune_wf_only_expr(lo, hi))
    dst_cfg.parent.mkdir(parents=True, exist_ok=True)
    dst_cfg.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    return dst_cfg


def _kill_test_winws(wait: float = 1.0):
    """Убить оставшиеся тестовые winws2 (configs\\tunetest\\...), не трогая рабочие."""
    if psutil is None:
        return
    killed = []
    for p in psutil.process_iter(["name"]):
        try:
            if (p.info.get("name") or "").lower() != "winws2.exe":
                continue
            cmd = " ".join(p.cmdline() or []).lower()
            if "tunetest" in cmd:
                p.kill()
                killed.append(p)
        except Exception:
            continue
    if killed:
        deadline = time.time() + wait
        while time.time() < deadline and any(p.is_running() for p in killed):
            time.sleep(0.05)


def _clean_tune_test_dir():
    try:
        if TUNE_TEST_DIR.is_dir():
            for f in TUNE_TEST_DIR.iterdir():
                try:
                    if f.is_file():
                        f.unlink()
                except Exception:
                    pass
    except Exception:
        pass


def flowseal2_dir() -> Path | None:
    """Каталог с рантаймом Flowseal 2.0.0 (bin/winws2.exe, lua, lists, presets)."""
    dirs = [APP_DIR / "flowseal2", RESOURCE_DIR / "flowseal2"] if FROZEN else [RESOURCE_DIR / "flowseal2", APP_DIR / "flowseal2"]
    for d in dirs:
        if (d / "bin" / "winws2.exe").is_file() and (d / "presets").is_dir():
            return d
    return None


def is_user_admin() -> bool:
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def clamp(v, lo, hi):
    return max(lo, min(hi, v))


# ---------------------------------------------------------------------------
# Проверки (пробы)
# ---------------------------------------------------------------------------

def _tcp(pid, name, url, category, critical, weight, read=65536, **opts):
    spec = dict(id=pid, name=name, type="tcp", url=url, category=category,
                critical=critical, weight=weight, read=read)
    spec.update(opts)
    return spec


def _ws(pid, name, host, path="/?v=10&encoding=json", category="blocked", critical=True, weight=1.0):
    return dict(id=pid, name=name, type="ws", host=host, path=path, port=443,
                category=category, critical=critical, weight=weight)


def _ytvideo(pid, name, video_id="dQw4w9WgXcQ", category="blocked", critical=True, weight=1.3,
             min_bytes=32768, body_wait=4.0):
    return dict(id=pid, name=name, type="ytvideo", video_id=video_id, category=category,
                critical=critical, weight=weight, min_bytes=min_bytes, body_wait=body_wait)


def _rbxcontent(pid, name, mode="thumb", url="", category="blocked", critical=True, weight=1.2, **opts):
    spec = dict(id=pid, name=name, type="rbxcontent", mode=mode, url=url, category=category,
                critical=critical, weight=weight)
    spec.update(opts)
    return spec


def _stun(pid, name, host, port, category="voice", critical=True, weight=1.0):
    return dict(id=pid, name=name, type="stun", host=host, port=port,
                category=category, critical=critical, weight=weight)


FULL_PROBES = [
    _tcp("youtube", "YouTube", "https://www.youtube.com/", "blocked", True, 1.2),
    _tcp("ytimg", "YouTube превью", "https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg", "blocked", True, 0.9,
         32768, min_bytes=10000, body_wait=2.5, expect=(200,)),
    # Google Video (googlevideo.com): без него не грузятся сами видео YouTube (даже если сайт открывается).
    # redirector проверяет только домен, а yt_video — реальный запуск видео: player API → videoplayback
    # с краевого сервера googlevideo → первые 32 КБ потока.
    _tcp("googlevideo", "Google Video (googlevideo)", "https://redirector.googlevideo.com/generate_204",
         "blocked", True, 0.9, 0, expect=(200, 204, 301, 302)),
    _tcp("googlevideo_map", "Google Video (redirector)", "https://redirector.googlevideo.com/report_mapping?di=no",
         "blocked", False, 0.5, 4096, min_bytes=15),
    _ytvideo("yt_video", "YouTube видео (запуск)", "dQw4w9WgXcQ", "blocked", True, 1.4, 32768, 4.0),
    # Discord: сайт (реальная докачка тела, а не только заголовки), API шлюза и WebSocket-шлюз (приложение
    # зависает на «Starting…», если gateway недоступен), CDN-ассет
    _tcp("discord", "Discord (сайт)", "https://discord.com/", "blocked", True, 1.2,
         read=131072, min_bytes=32768, body_wait=2.0),
    _tcp("discord_api", "Discord API (gateway)", "https://discord.com/api/v9/gateway", "blocked", True, 0.8,
         4096, min_bytes=20, expect=(200,), body_contains="wss://"),
    _ws("discord_ws", "Discord Gateway (WebSocket)", "gateway.discord.gg", "/?v=10&encoding=json", "blocked", True, 1.0),
    _tcp("discord_cdn", "Discord CDN", "https://cdn.discordapp.com/embed/avatars/0.png", "blocked", False, 0.6,
         8192, min_bytes=500, expect=(200,)),
    # Roblox: проверяем реальную загрузку контента (сайт с докачкой тела, API аватара, миниатюра
    # аватара/скина PNG с *.rbxcdn.com, ассет через assetdelivery → CDN) — иначе «всё работает»,
    # а в игре не грузятся скины игроков и GUI
    _tcp("roblox", "Roblox (сайт)", "https://www.roblox.com/", "blocked", True, 1.0,
         65536, min_bytes=16384, body_wait=2.0, expect=(200,)),
    _tcp("roblox_api", "Roblox API (аватар)", "https://avatar.roblox.com/v1/users/1/avatar", "blocked", False, 0.6,
         8192, min_bytes=300, expect=(200,), body_contains="assets"),
    _rbxcontent("roblox_assets", "Roblox ассеты (assetdelivery → CDN)", "asset",
                "https://assetdelivery.roblox.com/v1/asset/?id=1818", "blocked", True, 1.3, min_bytes=65536),
    dict(id="rbx_h3", name="Roblox ассеты по HTTP/3 (QUIC)", type="h3", asset_id="1818",
         category="blocked", critical=True, weight=1.3, min_bytes=200, url=""),
    _rbxcontent("rbx_cf", "Roblox скины/GUI (миниатюра → rbxcdn)", "thumb", "",
                "blocked", True, 1.1, min_bytes=8000),
    _tcp("rbx_akamai", "Roblox CDN (Akamai)", "https://c0.rbxcdn.com/", "blocked", True, 0.8),
    # Steam: магазин (с докачкой тела), сообщество и список серверов подключения (GetCMList)
    _tcp("steam", "Steam (магазин)", "https://store.steampowered.com/", "blocked", True, 1.0,
         read=65536, min_bytes=16384, body_wait=2.5),
    _tcp("steam_cm", "Steam (серверы подключения)", "https://api.steampowered.com/ISteamDirectory/GetCMList/v1/?cellid=0",
         "blocked", False, 0.9, 8192, min_bytes=500, expect=(200,), body_contains="serverlist"),
    _tcp("steam_community", "Steam Сообщество", "https://steamcommunity.com/", "blocked", False, 0.7,
         65536, min_bytes=8192, body_wait=2.0),
    # Instagram и X в РФ заблокированы сами по себе и не входят в быстрый набор мониторинга — в оценке
    # автоподбора не участвуют, иначе «здоровая» стратегия никогда не получала бы 100 в полном наборе.
    _tcp("wikipedia", "Wikipedia", "https://www.wikipedia.org/", "blocked", False, 0.7),
    _tcp("rutracker", "RuTracker", "https://rutracker.org/", "blocked", False, 0.7),
    _tcp("wot_site", "Мир танков (сайт)", "https://worldoftanks.ru/", "blocked", False, 0.8),
    _tcp("wot_tanki", "Мир танков (Lesta/tanki.su)", "https://tanki.su/", "blocked", False, 0.7),
    _tcp("wot_lesta", "Мир танков (Lesta.ru)", "https://lesta.ru/", "blocked", False, 0.6),
    _tcp("github", "GitHub", "https://github.com/", "normal", True, 0.8),
    _tcp("yandex", "Яндекс", "https://ya.ru/", "normal", True, 0.8),
    _tcp("vk", "VK", "https://vk.ru/", "normal", True, 0.8),
    _tcp("ozon", "Ozon", "https://www.ozon.ru/", "normal", True, 0.8),
    dict(id="ozon_h3", name="Ozon по HTTP/3 (QUIC)", type="h3site", url="https://ozon.ru/",
         expect=(200, 301, 302, 307, 308), category="normal", critical=True, weight=0.8),
    _tcp("mailru", "Mail.ru", "https://mail.ru/", "normal", True, 0.6),
    _tcp("gosuslugi", "Госуслуги", "https://www.gosuslugi.ru/", "normal", False, 0.6),
    _tcp("ok", "OK.ru", "https://ok.ru/", "normal", False, 0.6),
    _tcp("dzen", "Дзен", "https://dzen.ru/", "normal", False, 0.6),
    _stun("stun_cf", "Голос/UDP (Cloudflare STUN)", "stun.cloudflare.com", 3478, "voice", True, 1.5),
    _stun("stun_sipnet", "Голос/UDP (резерв, SIPNET)", "stun.sipnet.ru", 3478, "voice", False, 0.8),
]

QUICK_IDS = {"youtube", "ytimg", "googlevideo", "yt_video", "discord", "discord_api", "discord_ws", "roblox",
             "roblox_assets", "rbx_h3", "rbx_cf", "rbx_akamai", "steam", "wot_site", "wot_tanki", "github", "yandex", "vk",
             "ozon_h3", "stun_cf", "stun_sipnet"}
QUICK_PROBES = [p for p in FULL_PROBES if p["id"] in QUICK_IDS]


def _ws_parse_frame(buf: bytes):
    """Разбор одного кадра WebSocket (сервер → клиент). → (opcode, payload, consumed) | None (мало данных)."""
    if len(buf) < 2:
        return None
    opcode = buf[0] & 0x0F
    masked = bool(buf[1] & 0x80)
    plen = buf[1] & 0x7F
    off = 2
    if plen == 126:
        if len(buf) < 4:
            return None
        plen = int.from_bytes(buf[2:4], "big")
        off = 4
    elif plen == 127:
        if len(buf) < 10:
            return None
        plen = int.from_bytes(buf[2:10], "big")
        off = 10
    if plen > 65536:
        return (opcode, b"", len(buf))  # неожиданный огромный кадр — пропускаем
    if masked:
        if len(buf) < off + 4 + plen:
            return None
        mask = buf[off:off + 4]
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(buf[off + 4:off + 4 + plen]))
        return (opcode, payload, off + 4 + plen)
    if len(buf) < off + plen:
        return None
    return (opcode, bytes(buf[off:off + plen]), off + plen)


_BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
               "(KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36")
_YT_VR_UA = ("com.google.android.apps.youtube.vr.oculus/1.60.19 (Linux; U; Android 12L; "
             "eureka-user Build/SQ3A.220605.009.A1) gzip")


def _dechunk(data: bytes, limit: int = 65536) -> bytes:
    """Раскодировать chunked-тело HTTP (сколько помещается в limit)."""
    out = bytearray()
    buf = bytes(data)
    while buf and len(out) < limit:
        line, sep, rest = buf.partition(b"\r\n")
        if not sep:
            break
        try:
            n = int(line.strip().split(b";")[0], 16)
        except Exception:
            break
        if n <= 0:
            break
        out += rest[:n]
        buf = rest[n + 2:] if len(rest) >= n + 2 else b""
    return bytes(out[:limit])


def _https_exchange(host: str, method: str, path: str, headers: dict, body: bytes = b"",
                    timeout: float = 5.0, max_bytes: int = 2_000_000,
                    read_deadline: float | None = None, pr: "_PortRange | None" = None) -> dict:
    """Один HTTPS-запрос (TLS, HTTP/1.1, Connection: close) с таймингами. Для составных проб (yt_video)."""
    out = {"status": 0, "headers": {}, "body": b"", "conn_ms": None, "tls_ms": None,
           "first_ms": None, "total_ms": None, "error": ""}
    t0 = time.perf_counter()
    sock = ssock = None
    ctx = ssl.create_default_context()
    try:
        try:
            ip = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        except Exception as e:  # noqa: BLE001
            out["error"] = "DNS: " + str(e)[:60]
            return out
        t_dns = time.perf_counter()
        try:
            sock = _tcp_connect(ip, 443, timeout, pr)
        except Exception as e:  # noqa: BLE001
            out["error"] = "TCP: " + (type(e).__name__ if not str(e) else str(e))[:60]
            return out
        t_conn = time.perf_counter()
        out["conn_ms"] = round((t_conn - t_dns) * 1000)
        try:
            sock.settimeout(timeout)
            ssock = ctx.wrap_socket(sock, server_hostname=host)
        except Exception as e:  # noqa: BLE001
            out["error"] = "TLS: " + (type(e).__name__ if not str(e) else str(e))[:60]
            return out
        t_tls = time.perf_counter()
        out["tls_ms"] = round((t_tls - t_conn) * 1000)
        h = {"Host": host, "User-Agent": _BROWSER_UA, "Accept": "*/*", "Connection": "close"}
        h.update(headers or {})
        if method != "GET" or body:
            h["Content-Length"] = str(len(body))
        req = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
        ssock.sendall(req.encode("latin1", "replace") + (body or b""))
        data = bytearray()
        deadline = (time.perf_counter() + read_deadline) if read_deadline else None
        t_first = None
        while len(data) < max_bytes:
            if deadline is not None:
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    break
                ssock.settimeout(min(0.75, max(0.05, remaining)))
            else:
                ssock.settimeout(timeout)
            try:
                chunk = ssock.recv(65536)
            except socket.timeout:
                if deadline is not None:
                    continue
                break
            except Exception:  # noqa: BLE001
                break
            if not chunk:
                break
            if t_first is None:
                t_first = time.perf_counter()
            data += chunk
        t_end = time.perf_counter()
        out["first_ms"] = round((t_first - t0) * 1000) if t_first else None
        out["total_ms"] = round((t_end - t0) * 1000)
        raw = bytes(data)
        head, sep, body_bytes = raw.partition(b"\r\n\r\n")
        if not sep:
            out["error"] = "HTTP: пустой ответ" if not raw else "HTTP: неполный ответ"
            return out
        line = head.split(b"\r\n", 1)[0].decode("latin1", "replace")
        try:
            out["status"] = int(line.split(" ")[1])
        except Exception:
            out["status"] = 0
        hdrs = {}
        for hl in head.split(b"\r\n")[1:]:
            if b":" in hl:
                k, v = hl.split(b":", 1)
                hdrs[k.strip().lower()] = v.strip().lower()
        out["headers"] = hdrs
        if b"chunked" in hdrs.get(b"transfer-encoding", b""):
            body_bytes = _dechunk(body_bytes, limit=min(max_bytes, 1_000_000))
        out["body"] = body_bytes
        return out
    except Exception as e:  # noqa: BLE001
        out["error"] = (type(e).__name__ + ": " + str(e))[:70]
        return out
    finally:
        try:
            if ssock is not None:
                ssock.close()
            elif sock is not None:
                sock.close()
        except Exception:
            pass


def _h3_get(host: str, path: str, timeout: float = 6.0, local_port: int = 0) -> dict:
    """Один GET по HTTP/3 (QUIC) через aioquic. → {ok, status, bytes, ms, error}."""
    import asyncio
    import ssl as _ssl
    from aioquic.asyncio.client import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN, H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration

    class _H3(QuicConnectionProtocol):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            self._http = H3Connection(self._quic)
            self._waiters = {}

        async def get(self, authority, p, tmo):
            sid = self._quic.get_next_available_stream_id()
            self._http.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"),
                                           (b":authority", authority.encode()), (b":path", p.encode()),
                                           (b"user-agent", b"Mozilla/5.0")], end_stream=True)
            self.transmit()
            fut = asyncio.get_running_loop().create_future()
            self._waiters[sid] = fut
            return await asyncio.wait_for(fut, tmo)

        def quic_event_received(self, event):
            for he in self._http.handle_event(event):
                fut = self._waiters.get(getattr(he, "stream_id", None))
                if fut is None or fut.done():
                    continue
                if isinstance(he, HeadersReceived):
                    fut._h = he.headers
                elif isinstance(he, DataReceived):
                    fut._d = getattr(fut, "_d", b"") + he.data
                    if he.stream_ended:
                        fut.set_result((getattr(fut, "_h", []), getattr(fut, "_d", b"")))

    async def run():
        # aioquic при обрыве QUIC оставляет «Future exception was never retrieved» в stderr — глушим
        try:
            asyncio.get_running_loop().set_exception_handler(lambda loop, ctx: None)
        except Exception:
            pass
        cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN)
        cfg.verify_mode = _ssl.CERT_NONE
        cfg.idle_timeout = max(2.0, float(timeout))
        async with connect(host, 443, configuration=cfg, create_protocol=_H3, wait_connected=True,
                           local_port=int(local_port or 0)) as client:
            hdrs, data = await client.get(host, path, timeout)
        st = 0
        for k, v in hdrs:
            if k == b":status":
                try:
                    st = int(v.decode())
                except Exception:
                    st = 0
        return st, len(data)

    t0 = time.perf_counter()
    try:
        st, n = asyncio.run(asyncio.wait_for(run(), timeout=max(1.0, float(timeout))))
        return {"ok": True, "status": st, "bytes": n, "ms": round((time.perf_counter() - t0) * 1000)}
    except Exception as e:  # noqa: BLE001
        msg = type(e).__name__ + (": " + str(e) if str(e) else "")
        return {"ok": False, "status": 0, "bytes": 0, "ms": round((time.perf_counter() - t0) * 1000),
                "error": msg[:70]}


class Prober:
    def __init__(self, port_range=None):
        self.ctx = ssl.create_default_context()
        # диапазон локальных портов для проб автоподбора (None — обычные эфемерные порты ОС)
        self.pr = _PortRange(port_range[0], port_range[1]) if port_range else None

    def tcp(self, spec: dict, timeout: float = 5.0) -> dict:
        url = spec["url"]
        u = urlsplit(url)
        host = u.hostname
        port = int(spec.get("port") or u.port or 443)
        path = (u.path or "/") + (("?" + u.query) if u.query else "")
        expect = spec.get("expect")
        min_bytes = int(spec.get("min_bytes") or 0)
        body_wait = float(spec.get("body_wait") or 1.0)
        body_needle = str(spec.get("body_contains") or "")
        strict = bool(min_bytes > 0 or body_needle)
        res = {
            "id": spec["id"], "name": spec["name"], "type": "tcp",
            "category": spec["category"], "critical": spec["critical"],
            "weight": spec["weight"], "url": url, "host": host, "port": port,
            "ok": False, "status": 0, "ttfb_ms": None, "tls_ms": None,
            "conn_ms": None, "total_ms": None, "speed_kbps": None,
            "error": "",
        }
        t0 = time.perf_counter()
        sock = None
        ssock = None
        ctx = self.ctx
        if spec.get("insecure"):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        try:
            try:
                infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
                ip = infos[0][4][0]
            except Exception as e:
                res["error"] = "DNS: " + str(e)[:60]
                res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                return res
            t_dns = time.perf_counter()
            try:
                sock = _tcp_connect(ip, port, timeout, self.pr)
            except Exception as e:
                res["error"] = "TCP: " + (type(e).__name__ if not str(e) else str(e))[:60]
                res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                return res
            t_conn = time.perf_counter()
            try:
                sock.settimeout(timeout)
                ssock = ctx.wrap_socket(sock, server_hostname=host)
            except Exception as e:
                res["error"] = "TLS: " + (type(e).__name__ if not str(e) else str(e))[:60]
                res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                return res
            t_tls = time.perf_counter()
            req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                   f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                   f"(KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36\r\n"
                   f"Accept: */*\r\nConnection: close\r\n\r\n")
            ssock.sendall(req.encode())
            ssock.settimeout(timeout)
            first = b""
            while b"\r\n\r\n" not in first and len(first) < 16384:
                chunk = ssock.recv(4096)
                if not chunk:
                    break
                first += chunk
            t_first = time.perf_counter()
            if not first:
                res["error"] = "HTTP: пустой ответ"
                res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                return res
            hdr, _sep, rest = first.partition(b"\r\n\r\n")
            line = hdr.split(b"\r\n", 1)[0].decode("latin1", "replace")
            parts = line.split(" ")
            try:
                status = int(parts[1])
            except Exception:
                status = 0
            res["status"] = status
            res["ttfb_ms"] = round((t_first - t0) * 1000)
            res["conn_ms"] = round((t_conn - t_dns) * 1000)
            res["tls_ms"] = round((t_tls - t_conn) * 1000)
            status_ok = (status in expect) if expect else (100 <= status < 500)
            hdr_low = {}
            for hl in hdr.split(b"\r\n")[1:]:
                if b":" in hl:
                    k, v = hl.split(b":", 1)
                    hdr_low[k.strip().lower()] = v.strip().lower()
            no_body = status in (204, 304) or hdr_low.get(b"content-length") == b"0"
            # докачиваем тело: для строгих проб (min_bytes / body_contains) ждём до дедлайна,
            # чтобы поймать «сайт открылся, но бесконечно грузит» (заголовки пришли, тело — нет)
            body_total = len(rest)
            body_head = bytearray(rest[:16384])
            limit = int(spec.get("read", 65536))
            dl_start = time.perf_counter()
            dl_deadline = dl_start + body_wait
            while body_total < limit and not no_body:
                remaining = dl_deadline - time.perf_counter()
                if remaining <= 0:
                    break
                ssock.settimeout(min(0.75, max(0.05, remaining)))
                try:
                    chunk = ssock.recv(16384)
                except socket.timeout:
                    if strict:
                        continue
                    break
                except Exception:
                    break
                if not chunk:
                    break
                body_total += len(chunk)
                if len(body_head) < 16384:
                    body_head += chunk[: 16384 - len(body_head)]
            dl_dt = max(time.perf_counter() - dl_start, 0.002)
            try:
                res["speed_kbps"] = round((body_total / 1024.0) / dl_dt, 1)
            except Exception:
                res["speed_kbps"] = None
            res["total_ms"] = round((time.perf_counter() - t0) * 1000)
            res["ok"] = bool(status_ok)
            err = ""
            if not status_ok:
                err = f"HTTP {status}"
            elif min_bytes and body_total < min_bytes:
                res["ok"] = False
                err = f"загрузка не завершилась: {body_total} из ≥{min_bytes} Б"
            elif body_needle:
                bh = bytes(body_head)
                if b"chunked" in hdr_low.get(b"transfer-encoding", b""):
                    bh = _dechunk(bh, limit=65536)
                if body_needle.encode("utf-8", "replace").lower() not in bh.lower():
                    res["ok"] = False
                    err = f"в ответе нет «{body_needle}»"
            if err:
                res["error"] = err
            return res
        except Exception as e:
            res["error"] = (type(e).__name__ + ": " + str(e))[:70]
            res["total_ms"] = round((time.perf_counter() - t0) * 1000)
            return res
        finally:
            try:
                if ssock is not None:
                    ssock.close()
                elif sock is not None:
                    sock.close()
            except Exception:
                pass

    def ws(self, spec: dict, timeout: float = 5.0) -> dict:
        """WebSocket-шлюз (Discord Gateway): TLS + HTTP Upgrade → 101 + кадр Hello (op 10).

        Именно этот шлюз открывает Discord-приложение при запуске; если он не проходит,
        сайт может открываться, а приложение бесконечно висит на «Starting…».
        """
        host = spec["host"]
        port = int(spec.get("port") or 443)
        path = spec.get("path") or "/"
        res = {
            "id": spec["id"], "name": spec["name"], "type": "ws",
            "category": spec["category"], "critical": spec["critical"],
            "weight": spec["weight"], "url": f"wss://{host}{path}", "host": host, "port": port,
            "ok": False, "status": 0, "ttfb_ms": None, "tls_ms": None, "conn_ms": None,
            "total_ms": None, "speed_kbps": None, "hello": False, "error": "",
        }
        t0 = time.perf_counter()
        sock = None
        ssock = None
        try:
            try:
                infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
                ip = infos[0][4][0]
            except Exception as e:
                res["error"] = "DNS: " + str(e)[:60]
                res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                return res
            t_dns = time.perf_counter()
            try:
                sock = _tcp_connect(ip, port, timeout, self.pr)
            except Exception as e:
                res["error"] = "TCP: " + (type(e).__name__ if not str(e) else str(e))[:60]
                res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                return res
            t_conn = time.perf_counter()
            try:
                sock.settimeout(timeout)
                ssock = self.ctx.wrap_socket(sock, server_hostname=host)
            except Exception as e:
                res["error"] = "TLS: " + (type(e).__name__ if not str(e) else str(e))[:60]
                res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                return res
            t_tls = time.perf_counter()
            key = base64.b64encode(os.urandom(16)).decode("ascii")
            req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
                   f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                   f"(KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36\r\n\r\n")
            ssock.sendall(req.encode())
            deadline = time.perf_counter() + timeout
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 16384:
                remaining = deadline - time.perf_counter()
                if remaining <= 0:
                    break
                ssock.settimeout(remaining)
                try:
                    chunk = ssock.recv(4096)
                except socket.timeout:
                    break
                if not chunk:
                    break
                data += chunk
            t_first = time.perf_counter()
            if not data:
                res["error"] = "HTTP: пустой ответ"
                res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                return res
            head, _sep, rest = data.partition(b"\r\n\r\n")
            line = head.split(b"\r\n", 1)[0].decode("latin1", "replace")
            try:
                status = int(line.split(" ")[1])
            except Exception:
                status = 0
            res["status"] = status
            res["ttfb_ms"] = round((t_first - t0) * 1000)
            res["conn_ms"] = round((t_conn - t_dns) * 1000)
            res["tls_ms"] = round((t_tls - t_conn) * 1000)
            if status != 101:
                res["error"] = f"HTTP {status} (ожидается 101 Switching Protocols)"
                res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                return res
            accept = ""
            for hl in head.split(b"\r\n")[1:]:
                if b":" in hl:
                    k, v = hl.split(b":", 1)
                    if k.strip().lower() == b"sec-websocket-accept":
                        accept = v.strip().decode("latin1", "replace")
            want = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()).decode("ascii")
            if accept and accept != want:
                res["error"] = "неверный Sec-WebSocket-Accept"
                res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                return res
            buf = bytes(rest)
            hello = False
            deadline = time.perf_counter() + 3.0
            while time.perf_counter() < deadline:
                frame = _ws_parse_frame(buf)
                if frame is None:
                    remaining = deadline - time.perf_counter()
                    if remaining <= 0:
                        break
                    try:
                        ssock.settimeout(min(1.0, remaining))
                        chunk = ssock.recv(4096)
                    except socket.timeout:
                        continue
                    except Exception:
                        break
                    if not chunk:
                        break
                    buf += chunk
                    continue
                opcode, payload, consumed = frame
                buf = buf[consumed:]
                if opcode == 1 and b'"op":10' in payload.replace(b" ", b""):
                    hello = True
                    break
            res["hello"] = hello
            res["total_ms"] = round((time.perf_counter() - t0) * 1000)
            res["ok"] = bool(hello)
            if not hello and not res["error"]:
                res["error"] = "нет Hello (op 10) от WebSocket-шлюза"
            return res
        except Exception as e:  # noqa: BLE001
            res["error"] = (type(e).__name__ + ": " + str(e))[:70]
            res["total_ms"] = round((time.perf_counter() - t0) * 1000)
            return res
        finally:
            try:
                if ssock is not None:
                    ssock.close()
                elif sock is not None:
                    sock.close()
            except Exception:
                pass

    def ytvideo(self, spec: dict, timeout: float = 5.0) -> dict:
        """Реальный запуск видео YouTube: innertube player API → формат videoplayback → первые КБ потока.

        Ловит случай «сайт и превью открываются, а видео не запускается / грузится очень долго»:
        player API идёт на www.youtube.com, а сам поток — с краевого сервера *.googlevideo.com,
        который DPI может резать или тормозить отдельно.
        """
        vid = spec.get("video_id") or "dQw4w9WgXcQ"
        video_wait = float(spec.get("body_wait") or 4.0)
        min_bytes = int(spec.get("min_bytes") or 32768)
        res = {
            "id": spec["id"], "name": spec["name"], "type": "ytvideo",
            "category": spec["category"], "critical": spec["critical"],
            "weight": spec["weight"], "url": f"https://www.youtube.com/watch?v={vid}",
            "host": "googlevideo.com", "video_host": "", "port": 443, "api_ms": None,
            "ok": False, "status": 0, "ttfb_ms": None, "tls_ms": None, "conn_ms": None,
            "total_ms": None, "speed_kbps": None, "video_bytes": 0, "error": "",
        }
        t0 = time.perf_counter()
        client = {"clientName": "ANDROID_VR", "clientVersion": "1.60.19", "deviceMake": "Oculus",
                  "deviceModel": "Quest 3", "androidSdkVersion": 32, "osName": "Android",
                  "osVersion": "12L", "hl": "en", "gl": "US"}
        body = json.dumps({"context": {"client": client}, "videoId": vid,
                           "contentCheckOk": True, "racyCheckOk": True}).encode()
        api = _https_exchange("www.youtube.com", "POST", "/youtubei/v1/player?prettyPrint=false",
                              {"Content-Type": "application/json", "User-Agent": _YT_VR_UA,
                               "X-YouTube-Client-Name": "28", "X-YouTube-Client-Version": "1.60.19",
                               "Origin": "https://www.youtube.com"}, body=body, timeout=timeout,
                              max_bytes=2_000_000, read_deadline=max(2.0, timeout), pr=self.pr)
        res["api_ms"] = api.get("total_ms")
        res["conn_ms"] = api.get("conn_ms")
        res["tls_ms"] = api.get("tls_ms")
        if api.get("error") or api.get("status") != 200:
            res["error"] = "player API: " + (api.get("error") or f"HTTP {api.get('status')}")
            res["total_ms"] = round((time.perf_counter() - t0) * 1000)
            return res
        try:
            j = json.loads(api["body"].decode("utf-8", "replace"))
        except Exception:  # noqa: BLE001
            res["error"] = "player API: некорректный ответ"
            res["total_ms"] = round((time.perf_counter() - t0) * 1000)
            return res
        ps = j.get("playabilityStatus") or {}
        if str(ps.get("status") or "") != "OK":
            res["error"] = f"player API: {ps.get('status') or '?'} {str(ps.get('reason') or '')[:60]}".strip()
            res["total_ms"] = round((time.perf_counter() - t0) * 1000)
            return res
        sd = j.get("streamingData") or {}
        fmts = [f for f in ((sd.get("adaptiveFormats") or []) + (sd.get("formats") or []))
                if f.get("url") and "videoplayback" in str(f.get("url"))]
        fmt = next((f for f in fmts if "video/mp4" in str(f.get("mimeType") or "")), fmts[0] if fmts else None)
        if not fmt:
            res["error"] = "player API: нет ссылок videoplayback"
            res["total_ms"] = round((time.perf_counter() - t0) * 1000)
            return res
        u = urlsplit(str(fmt["url"]))
        vhost = u.hostname or ""
        res["video_host"] = vhost
        res["host"] = vhost
        t_api_done = time.perf_counter()
        v = _https_exchange(vhost, "GET", (u.path or "/") + (("?" + u.query) if u.query else ""),
                            {"Range": "bytes=0-65535", "Origin": "https://www.youtube.com",
                             "Referer": "https://www.youtube.com/", "Accept": "*/*",
                             "User-Agent": _BROWSER_UA}, timeout=timeout,
                            max_bytes=max(min_bytes * 3, 200000), read_deadline=video_wait, pr=self.pr)
        res["status"] = int(v.get("status") or 0)
        res["video_bytes"] = len(v.get("body") or b"")
        res["conn_ms"] = v.get("conn_ms")
        res["tls_ms"] = v.get("tls_ms")
        if v.get("first_ms") is not None:
            res["ttfb_ms"] = round((t_api_done - t0) * 1000 + float(v.get("first_ms") or 0))
        res["total_ms"] = round((time.perf_counter() - t0) * 1000)
        if v.get("error"):
            res["error"] = "видео: " + str(v["error"])
            return res
        if res["status"] not in (200, 206):
            res["error"] = f"видео: HTTP {res['status']}"
            return res
        nb = int(res["video_bytes"])
        if nb < min_bytes:
            res["error"] = f"видео не загрузилось: {nb} из ≥{min_bytes} Б за {video_wait:g} с"
            return res
        try:
            res["speed_kbps"] = round((nb / 1024.0) / max(0.002, float(v.get("total_ms") or 1) / 1000.0), 1)
        except Exception:
            res["speed_kbps"] = None
        res["ok"] = True
        return res

    def rbxcontent(self, spec: dict, timeout: float = 5.0) -> dict:
        """Реальная загрузка контента Roblox: миниатюра аватара/скина (thumbnails API → PNG с *.rbxcdn.com)
        или ассет (assetdelivery.roblox.com → редирект на CDN → байты). Ловит случай «пробы зелёные,
        а в игре не грузятся скины игроков и GUI»."""
        mode = spec.get("mode") or "thumb"
        read_deadline = float(spec.get("read_deadline") or 5.0)
        res = {
            "id": spec["id"], "name": spec["name"], "type": "rbxcontent", "mode": mode,
            "category": spec["category"], "critical": spec["critical"], "weight": spec["weight"],
            "url": "", "host": "", "port": 443, "ok": False, "status": 0, "ttfb_ms": None,
            "tls_ms": None, "conn_ms": None, "total_ms": None, "speed_kbps": None, "bytes": 0, "error": "",
        }
        t0 = time.perf_counter()

        def req(url):
            u = urlsplit(url)
            return _https_exchange(u.hostname or "", "GET",
                                   (u.path or "/") + (("?" + u.query) if u.query else ""),
                                   {"Accept": "*/*"}, timeout=timeout,
                                   max_bytes=spec.get("max_bytes", 600000), read_deadline=read_deadline, pr=self.pr)

        try:
            if mode == "thumb":
                start = ("https://thumbnails.roblox.com/v1/users/avatar?userIds=1&size=420x420"
                         "&format=Png&isCircular=false")
            else:
                start = spec.get("url") or "https://assetdelivery.roblox.com/v1/asset/?id=1818"
            res["url"] = start
            res["host"] = urlsplit(start).hostname or ""
            target, r = start, None
            for hop in range(4):
                r = req(target)
                res["conn_ms"], res["tls_ms"] = r.get("conn_ms"), r.get("tls_ms")
                res["status"] = int(r.get("status") or 0)
                if r.get("error"):
                    res["error"] = ("" if hop == 0 else "редирект: ") + str(r["error"])
                    res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                    return res
                if res["status"] in (301, 302, 303, 307, 308):
                    hdrs = r.get("headers") or {}
                    loc = hdrs.get(b"location") or hdrs.get("location") or b""
                    if isinstance(loc, str):
                        loc = loc.encode("latin1", "replace")
                    loc = loc.decode("utf-8", "replace").strip()
                    if not loc:
                        res["error"] = f"HTTP {res['status']} без Location"
                        res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                        return res
                    target = urljoin(target, loc)
                    res["url"] = target
                    continue
                break
            else:
                res["error"] = "слишком много редиректов"
                res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                return res
            body = bytes((r or {}).get("body") or b"")
            st = int((r or {}).get("status") or 0)
            res["host"] = urlsplit(target).hostname or res["host"]
            res["ttfb_ms"] = (r or {}).get("first_ms")
            if st not in (200, 206):
                res["error"] = f"HTTP {st}"
                res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                return res
            if mode == "thumb":
                if b'"imageUrl"' not in body:
                    res["error"] = "в ответе API нет imageUrl"
                    res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                    return res
                try:
                    items = (json.loads(body.decode("utf-8", "replace")).get("data") or [])
                    img = next((it.get("imageUrl") for it in items if isinstance(it, dict) and it.get("imageUrl")), "")
                except Exception:
                    img = ""
                if not img:
                    res["error"] = "API не вернул ссылку на изображение"
                    res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                    return res
                r2 = req(img)
                res["status"] = int(r2.get("status") or 0)
                res["host"] = urlsplit(img).hostname or res["host"]
                res["url"] = img
                res["conn_ms"], res["tls_ms"] = r2.get("conn_ms"), r2.get("tls_ms")
                res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                if r2.get("error"):
                    res["error"] = "картинка: " + str(r2["error"])
                    return res
                body = bytes(r2.get("body") or b"")
                res["ttfb_ms"] = r2.get("first_ms")
                if res["status"] != 200:
                    res["error"] = f"картинка: HTTP {res['status']}"
                    return res
                if not body.startswith(b"\x89PNG"):
                    res["error"] = "картинка: это не PNG"
                    return res
                need = int(spec.get("min_bytes") or 8000)
                res["bytes"] = len(body)
                if len(body) < need:
                    res["error"] = f"картинка не догрузилась: {len(body)} из ≥{need} Б"
                    return res
                res["ok"] = True
                return res
            hdrs = (r or {}).get("headers") or {}
            te = str(hdrs.get(b"transfer-encoding") or "")
            try:
                cl_i = int(str(hdrs.get(b"content-length") or "0"))
            except Exception:
                cl_i = 0
            low = body[:512].lstrip().lower()
            if low.startswith(b"<!doctype") or low.startswith(b"<html"):
                res["error"] = "вместо ассета пришла HTML-страница"
                return res
            cap = int(spec.get("max_bytes", 600000))
            if cl_i and "chunked" not in te.lower() and len(body) < min(cl_i, cap) - 1024:
                res["bytes"] = len(body)
                res["error"] = f"ассет не догрузился: {len(body)} из {cl_i} Б"
                return res
            need = int(spec.get("min_bytes") or 65536)
            res["bytes"] = len(body)
            if len(body) < need:
                res["error"] = f"ассет не догрузился: {len(body)} из ≥{need} Б"
                return res
            res["ok"] = True
            return res
        except Exception as e:  # noqa: BLE001
            res["error"] = (type(e).__name__ + ": " + str(e))[:70]
            res["total_ms"] = round((time.perf_counter() - t0) * 1000)
            return res

    def h3(self, spec: dict, timeout: float = 7.0) -> dict:
        """HTTP/3 (QUIC) загрузка ассета Roblox: assetdelivery (TCP) → редирект на *.rbxcdn.com → GET по HTTP/3.
        Roblox Player качает скины/GUI/одежду по QUIC; UDP-правила вида fake×10 рвут это, а TCP-пробы
        такого не видят (стратегия «100 здоровая», а скины серые)."""
        res = {
            "id": spec["id"], "name": spec["name"], "type": "h3", "category": spec["category"],
            "critical": spec["critical"], "weight": spec["weight"], "url": "", "host": "", "port": 443,
            "ok": False, "status": 0, "ttfb_ms": None, "tls_ms": None, "conn_ms": None, "total_ms": None,
            "speed_kbps": None, "bytes": 0, "error": "",
        }
        timeout = max(float(timeout), 7.0)
        t0 = time.perf_counter()
        asset_id = str(spec.get("asset_id") or "1818")
        start = f"https://assetdelivery.roblox.com/v1/asset/?id={asset_id}"
        res["url"] = start
        res["host"] = "assetdelivery.roblox.com"
        try:
            try:
                import aioquic  # noqa: F401
            except Exception:
                res["error"] = "модуль aioquic не установлен"
                res["total_ms"] = 0
                return res
            r = _https_exchange("assetdelivery.roblox.com", "GET", f"/v1/asset/?id={asset_id}",
                                {"Accept": "*/*"}, timeout=timeout, max_bytes=2000, read_deadline=timeout, pr=self.pr)
            if r.get("error"):
                res["error"] = "assetdelivery: " + str(r["error"])[:60]
                res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                return res
            hdrs = r.get("headers") or {}
            loc = hdrs.get(b"location") or hdrs.get("location") or b""
            if isinstance(loc, str):
                loc = loc.encode("latin1", "replace")
            loc = loc.decode("utf-8", "replace").strip()
            if not loc:
                res["status"] = int(r.get("status") or 0)
                res["error"] = f"assetdelivery: HTTP {res['status']} без Location"
                res["total_ms"] = round((time.perf_counter() - t0) * 1000)
                return res
            u = urlsplit(loc)
            host = u.hostname or ""
            path = (u.path or "/") + (("?" + u.query) if u.query else "")
            res["url"] = loc
            res["host"] = host
            out = _h3_get(host, path, timeout=timeout, local_port=_reserve_udp_port(self.pr))
            res["total_ms"] = round((time.perf_counter() - t0) * 1000)
            res["ttfb_ms"] = out.get("ms")
            res["status"] = int(out.get("status") or 0)
            res["bytes"] = int(out.get("bytes") or 0)
            if not out.get("ok"):
                res["error"] = "HTTP/3: " + str(out.get("error") or "ошибка")[:70]
                return res
            if res["status"] not in (200, 206):
                res["error"] = f"HTTP/3: HTTP {res['status']}"
                return res
            need = int(spec.get("min_bytes") or 200)
            if res["bytes"] < need:
                res["error"] = f"HTTP/3: не догрузилось {res['bytes']} из ≥{need} Б"
                return res
            res["ok"] = True
            return res
        except Exception as e:  # noqa: BLE001
            res["error"] = (type(e).__name__ + ": " + str(e))[:70]
            res["total_ms"] = round((time.perf_counter() - t0) * 1000)
            return res

    def h3site(self, spec: dict, timeout: float = 5.0) -> dict:
        """HTTP/3 (QUIC) до сайта: браузеры сначала пробуют QUIC, и если стратегия его ломает
        (fake-пакеты на UDP 443), сайт «думает» несколько секунд перед откатом на TCP."""
        res = {"id": spec["id"], "name": spec["name"], "type": "h3site", "category": spec["category"],
               "critical": spec["critical"], "weight": spec["weight"], "url": spec["url"], "host": "", "port": 443,
               "ok": False, "status": 0, "ttfb_ms": None, "tls_ms": None, "conn_ms": None, "total_ms": None,
               "speed_kbps": None, "bytes": 0, "error": ""}
        u = urlsplit(spec["url"])
        host = u.hostname or ""
        path = (u.path or "/") + (("?" + u.query) if u.query else "")
        res["host"] = host
        timeout = max(float(timeout), 4.0)
        try:
            try:
                import aioquic  # noqa: F401
            except Exception:
                res["error"] = "модуль aioquic не установлен"
                res["total_ms"] = 0
                return res
            out = _h3_get(host, path, timeout=timeout, local_port=_reserve_udp_port(self.pr))
            res["total_ms"] = out.get("ms")
            res["ttfb_ms"] = out.get("ms")
            res["status"] = int(out.get("status") or 0)
            res["bytes"] = int(out.get("bytes") or 0)
            if not out.get("ok"):
                res["error"] = "HTTP/3: " + str(out.get("error") or "ошибка")[:70]
                return res
            expect = tuple(spec.get("expect") or ())
            if expect and res["status"] not in expect:
                res["error"] = f"HTTP/3: HTTP {res['status']}"
                return res
            if not expect and not (100 <= res["status"] < 400):
                res["error"] = f"HTTP/3: HTTP {res['status']}"
                return res
            need = int(spec.get("min_bytes") or 0)
            if need and res["bytes"] < need:
                res["error"] = f"HTTP/3: мало данных {res['bytes']} из ≥{need} Б"
                return res
            res["ok"] = True
            return res
        except Exception as e:  # noqa: BLE001
            res["error"] = (type(e).__name__ + ": " + str(e))[:70]
            res["total_ms"] = 0
            return res

    def stun(self, spec: dict, tries: int = 3, timeout: float = 1.2) -> dict:
        host = spec["host"]
        port = int(spec["port"])
        res = {
            "id": spec["id"], "name": spec["name"], "type": "stun",
            "category": spec.get("category", "voice"), "critical": spec["critical"],
            "weight": spec["weight"], "host": host, "port": port,
            "ok": False, "rtt_ms": None, "loss": 1.0,
            "replies": 0, "tries": tries, "error": "",
        }
        try:
            ip = socket.gethostbyname(host)
        except Exception as e:
            res["error"] = "DNS: " + str(e)[:60]
            return res
        rtts = []
        replies = 0
        for _ in range(tries):
            try:
                s = _udp_socket(self.pr)
            except Exception as e:
                res["error"] = "UDP: " + str(e)[:60]
                break
            try:
                tid = os.urandom(12)
                req = struct.pack("!HHI12s", 0x0001, 0, 0x2112A442, tid)
                t0 = time.perf_counter()
                s.sendto(req, (ip, port))
                deadline = t0 + timeout
                # winws2 (fake stun) может подкинуть клиенту поддельный ответ со своим
                # transaction id — читаем все датаграммы до дедлайна и ждём настоящий,
                # в котором transaction id совпадает с нашим.
                while True:
                    remaining = deadline - time.perf_counter()
                    if remaining <= 0:
                        break
                    s.settimeout(remaining)
                    try:
                        data, _addr = s.recvfrom(512)
                    except Exception:
                        break
                    if len(data) >= 20 and data[:2] == b"\x01\x01" and data[4:8] == b"\x21\x12\xa4\x42" and data[8:20] == tid:
                        rtts.append((time.perf_counter() - t0) * 1000)
                        replies += 1
                        break
            except Exception:
                pass
            finally:
                s.close()
            time.sleep(0.05)
        res["replies"] = replies
        res["loss"] = round(1.0 - replies / float(tries), 3)
        if replies:
            res["rtt_ms"] = round(statistics.mean(rtts), 1)
        res["ok"] = replies >= (tries // 2 + 1)
        if not res["ok"] and not res["error"]:
            res["error"] = "нет ответа STUN"
        return res


def run_suite(probes_spec, prober: Prober | None = None, timeout: float = 5.0, retries: int = 0) -> list:
    prober = prober or Prober()

    def one(spec):
        if spec["type"] == "stun":
            return prober.stun(spec, tries=3 if spec in FULL_PROBES else 2, timeout=1.1)
        if spec.get("type") == "ws":
            return prober.ws(spec, timeout=timeout)
        if spec.get("type") == "ytvideo":
            return prober.ytvideo(spec, timeout=timeout)
        if spec.get("type") == "rbxcontent":
            return prober.rbxcontent(spec, timeout=timeout)
        if spec.get("type") == "h3":
            return prober.h3(spec, timeout=timeout)
        if spec.get("type") == "h3site":
            return prober.h3site(spec, timeout=timeout)
        return prober.tcp(spec, timeout=timeout)

    workers = min(6, max(4, len(probes_spec)))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        results = list(ex.map(one, probes_spec))
    # Повтор провалившихся проб: одиночный таймаут TLS-рукопожатия (DPI/сеть) — ещё не сбой сервиса
    # (Discord/YouTube при этом продолжают работать через уже открытые соединения). Повторяем через
    # паузу: если повтор прошёл — берём его результат, иначе остаётся исходный провал.
    for attempt in range(max(0, int(retries or 0))):
        bad_idx = [i for i, r in enumerate(results) if not r.get("ok")]
        if not bad_idx:
            break
        time.sleep(1.0 + 1.5 * attempt)
        with ThreadPoolExecutor(max_workers=min(10, max(2, len(bad_idx)))) as ex:
            again = list(ex.map(one, [probes_spec[i] for i in bad_idx]))
        for i, r2 in zip(bad_idx, again):
            if r2.get("ok"):
                results[i] = r2
    return results


def score_results(results: list) -> dict:
    if not results:
        return {"score": 0.0, "health": 0.0, "avg_ttfb": None, "voice_rtt": None,
                "voice_loss": 1.0, "crit_fail": 0, "normal_fail": 0,
                "voice_fail": 0, "ok_count": 0, "total": 0}
    total_w = sum(r["weight"] for r in results) or 1.0
    ok_w = sum(r["weight"] for r in results if r["ok"])
    health = 100.0 * ok_w / total_w

    tcp_ok = [r for r in results if r["type"] == "tcp" and r["ok"] and r.get("ttfb_ms") is not None]
    avg_ttfb = statistics.mean([r["ttfb_ms"] for r in tcp_ok]) if tcp_ok else 6000.0

    voice = [r for r in results if r["type"] == "stun"]
    v_replies = sum(r.get("replies", 0) for r in voice)
    v_tries = sum(r.get("tries", 0) for r in voice)
    voice_loss = (1.0 - v_replies / float(v_tries)) if v_tries else 0.0
    rtts = [(r["rtt_ms"], r["weight"]) for r in voice if r["ok"] and r.get("rtt_ms") is not None]
    if rtts:
        wsum = sum(w for _, w in rtts)
        voice_rtt = sum(v * w for v, w in rtts) / wsum if wsum else None
    else:
        voice_rtt = None
    voice_fail = sum(1 for r in voice if not r["ok"])

    crit_fail = sum(1 for r in results if r["critical"] and not r["ok"])
    normal_fail = sum(1 for r in results if r["category"] == "normal" and not r["ok"])

    lat_pen = clamp((avg_ttfb - 450.0) / 80.0, 0.0, 12.0)
    # Медленные ответы отдельных сайтов (в т.ч. рунета): средний TTFB их «съедает», поэтому
    # штрафуем каждую пробу с TTFB > 1.2 с — стратегия «100 здоровая, но сайт думает 10 секунд»
    # больше не получает высший балл.
    slow_items = [(float(r.get("ttfb_ms")), r.get("id"), r.get("name"))
                  for r in results
                  if r.get("ok") and r.get("ttfb_ms") is not None
                  and r.get("type") in ("tcp", "ws", "rbxcontent") and float(r.get("ttfb_ms")) > 1200.0]
    slow_pen = min(18.0, sum(min(9.0, (t - 1000.0) / 250.0) for t, _, _ in slow_items))
    worst_ttfb = max([float(r.get("ttfb_ms")) for r in results
                      if r.get("ttfb_ms") is not None and r.get("type") in ("tcp", "ws", "rbxcontent")] or [0.0])
    voice_pen = 0.0
    if voice:
        if voice_loss > 0:
            voice_pen += min(30.0, voice_loss * 40.0)
        if voice_rtt is not None and voice_rtt > 220.0:
            voice_pen += min(15.0, (voice_rtt - 220.0) / 30.0)
        voice_pen += voice_fail * 5.0
    normal_pen = normal_fail * 12.0

    score = clamp(health - lat_pen - slow_pen - voice_pen - normal_pen, 0.0, 100.0)
    rank = score - crit_fail * 18.0 - normal_fail * 10.0 - voice_fail * 8.0
    return {
        "score": round(score, 1),
        "health": round(health, 1),
        "avg_ttfb": round(avg_ttfb, 1),
        "worst_ttfb": round(worst_ttfb, 1),
        "voice_rtt": round(voice_rtt, 1) if voice_rtt is not None else None,
        "voice_loss": round(voice_loss, 3),
        "crit_fail": crit_fail,
        "normal_fail": normal_fail,
        "voice_fail": voice_fail,
        "ok_count": sum(1 for r in results if r["ok"]),
        "total": len(results),
        "lat_pen": round(lat_pen, 1),
        "slow_pen": round(slow_pen, 1),
        "voice_pen": round(voice_pen, 1),
        "normal_pen": round(normal_pen, 1),
        "rank": round(rank, 1),
    }


# ---------------------------------------------------------------------------
# winws2
# ---------------------------------------------------------------------------

def _strip_port_443(value: str) -> str:
    """Убрать UDP-порт 443 (QUIC) из списка портов вида «443,19294-19344,50000-50100»."""
    out = []
    for tok in value.split(","):
        tok = tok.strip()
        if not tok:
            continue
        if "-" in tok:
            try:
                a, b = [int(x) for x in tok.split("-", 1)]
            except Exception:
                out.append(tok)
                continue
            if b < 443 or a > 443:
                out.append(tok)
            elif a == b == 443:
                continue
            elif a == 443:
                out.append(f"444-{b}")
            elif b == 443:
                out.append(f"{a}-442")
            else:
                out.append(f"{a}-442")
                out.append(f"444-{b}")
        elif tok == "443":
            continue
        else:
            out.append(tok)
    return ",".join(out)


def strip_udp_443_args(args: list) -> list:
    """Исключить UDP-порт 443 (QUIC/HTTP3) из захвата WinDivert (--wf-udp-out / --wf-udp-in).

    Проверено на реальном HTTP/3-клиенте: когда winws2 с lua-init перехватывает UDP 443
    (в пресетах вроде «by tryapochka v3»: --wf-udp-out=443-65535), QUIC к сайтам рунета
    (Ozon) и к Roblox CDN перестаёт работать — браузер/Roblox «думают» секунды перед
    откатом на TCP (в Roblox часть скинов остаётся серой). Если 443 не перехватывать,
    QUIC проходит напрямую (Ozon по HTTP/3 — 0.1–0.2 с, Roblox — 1.2 с), а заблокированные
    сайты просто откатываются на TCP, где их десинкают TCP-правила пресета.
    """
    out = []
    for a in args:
        s = a.strip()
        low = s.lower()
        for pref in ("--wf-udp-out=", "--wf-udp-in="):
            if low.startswith(pref):
                val = s[len(pref):]
                new_val = _strip_port_443(val)
                s = pref + new_val if new_val else None
                break
        if s:
            out.append(s if s.startswith("--wf-udp") else a)
    return out


def _insert_ru_udp_pass(args: list) -> list:
    """Исключить UDP 443 из захвата WinDivert (QUIC не перехватываем — см. strip_udp_443_args)."""
    return strip_udp_443_args(args)


def _insert_other_sites_profile(args: list) -> list:
    """Поставить hostlist-профиль «Мои сайты» (lists/other.txt, hostfakesplit) ПЕРЕД профилем
    «Google TCP» (ipset-google, pass). Иначе заблокированные в РФ рекламные/трекерные домены на
    Google-адресах (doubleclick, googlesyndication, … из other.txt) не десинкаются и висят по
    8+ секунд — страницы зарубежных сайтов «думают» перед загрузкой."""
    if any(a.strip() in ("--name=ZapTune_Other_Sites", "'--name=ZapTune_Other_Sites'") for a in args):
        return args
    gi = next((k for k, a in enumerate(args)
               if a.strip() in ("--name=Google TCP", "'--name=Google TCP'")), None)
    if gi is None:
        return args
    ni = gi
    while ni > 0 and args[ni].strip() != "--new":
        ni -= 1
    if args[ni].strip() != "--new":
        return args
    block = ["--new", "--name=ZapTune_Other_Sites", "--filter-tcp=80,443-65535",
             "--hostlist=lists/other.txt", "--out-range=-d10", "--payload=tls_client_hello",
             "--lua-desync=hostfakesplit:host=ozon.ru:tcp_ts=-1000:tcp_md5:repeats=4"]
    return args[:ni] + block + args[ni:]


def _neutralize_discord_udp_all(args: list) -> list:
    """Профиль «Discord · UDP» с payload=all (fake stun_pat на все UDP-пакеты Discord, включая
    медиа-поток WebRTC) заменяется на pass: голос и демонстрация экрана Discord идут по UDP
    медиа-каналу, и лишние fake-пакеты в начале потока могут мешать screen share. STUN/ip-discovery
    Discord обрабатывает отдельный фиксированный профиль «Голосовые звонки/чаты»."""
    out = []
    i = 0
    n = len(args)
    while i < n:
        a = args[i]
        if a.strip() == "--new":
            j = i + 1
            while j < n and args[j].strip() != "--new":
                j += 1
            blk = args[i + 1:j]
            low_names = " ".join(x.lower() for x in blk if x.strip().startswith(("--name=", "'--name=")))
            has_udp = any(x.strip().startswith("--filter-udp=") for x in blk)
            has_all = any(x.strip() == "--payload=all" for x in blk)
            if "discord" in low_names and has_udp and has_all:
                new_blk = []
                inserted = False
                for x in blk:
                    if x.strip().startswith("--lua-desync="):
                        if not inserted:
                            new_blk.append("--lua-desync=pass")
                            inserted = True
                        continue
                    new_blk.append(x)
                if not inserted:
                    new_blk.append("--lua-desync=pass")
                blk = new_blk
            out.append(a)
            out.extend(blk)
            i = j
        else:
            out.append(a)
            i += 1
    return out


_ZAP_VOICE_MEDIA_NAME = "--name=ZapTune_Discord_Voice_Media"


def _protect_discord_voice_media(args: list) -> list:
    """Поставить ПЕРЕД профилем голоса Discord профиль, который дублирует fake-пакеты для первых
    8 исходящих пакетов всего UDP-потока голоса (порты 19294-19344, 50000-50100) — включая
    RTP-медиа, а не только STUN/IP discovery. В «by tryapochka v3» это делает общий профиль
    «Все сайты UDP (айпи)», а в Flowseal 2 такого профиля нет: DPI периодически задерживает или
    роняет медиа-UDP, и пинг в звонке подскакивает до ~1.2–1.3 с (Ping timeout/Reconnection
    started в логе WebRTC Discord). Blob и repeats берутся из голосового профиля самого пресета
    (stun_pat/4 у v3, ACTIVE_DISCORD/6 у Flowseal 2), чтобы не менять проверенную стратегию."""
    if any(a.strip() == _ZAP_VOICE_MEDIA_NAME for a in args):
        return args
    starts = [i for i, a in enumerate(args) if a.strip() == "--new"]
    for si in starts:
        ei = next((k for k in starts if k > si), len(args))
        blk = [a.strip() for a in args[si + 1:ei]]
        l7 = next((a for a in blk if a.startswith("--filter-l7=")), "").lower()
        payload = next((a for a in blk if a.startswith("--payload=")), "").lower()
        if not ("stun" in l7 and "discord" in l7 and "discord_ip_discovery" in payload):
            continue
        fake = next((a for a in blk if a.startswith("--lua-desync=fake:") and "blob=" in a), "")
        m_blob = re.search(r"blob=([A-Za-z0-9_]+)", fake)
        m_rep = re.search(r"repeats=(\d+)", fake)
        blob = m_blob.group(1) if m_blob else "stun_pat"
        reps = m_rep.group(1) if m_rep else "4"
        block = ["--new", _ZAP_VOICE_MEDIA_NAME,
                 "--filter-udp=19294-19344,50000-50100",
                 "--out-range=-n8", "--payload=all",
                 f"--lua-desync=fake:blob={blob}:repeats={reps}"]
        return args[:si] + block + args[si:]
    return args


def transform_preset(preset_path: Path, out_path: Path) -> Path:
    """Повторяет преобразование пресета в конфиг winws2, как это делает GUI."""
    text = preset_path.read_text(encoding="utf-8", errors="replace")
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("--name=") and (" " in line or any(ord(c) > 127 for c in line)):
            line = "'" + line + "'"
        out.append(line)
    out = _insert_other_sites_profile(out)
    out = _neutralize_discord_udp_all(out)
    out = _protect_discord_voice_media(out)
    out = strip_udp_443_args(out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    return out_path


_BAT_WINWS2_RE = re.compile(r'winws2\.exe"?\s+(.*)$', re.S)
_BAT_VAR_RE = re.compile(r"%[A-Za-z_][A-Za-z0-9_]*%")


def _join_bat_continuations(text: str) -> str:
    """Склеивает строки .bat, продолженные символом ^."""
    out, buf = [], ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if buf:
            if not line.strip():
                continue  # пустые строки внутри продолжения команды пропускаем
            line = buf + " " + line.lstrip()
            buf = ""
        if line.endswith("^"):
            buf = line[:-1].rstrip()
            continue
        out.append(line)
    if buf:
        out.append(buf)
    return "\n".join(out)


def _split_win_args(cmd: str) -> list:
    """Разбивает командную строку как Windows (двойные кавычки убираются)."""
    args, cur, inq, has = [], [], False, False
    for ch in cmd:
        if ch == '"':
            inq = not inq
            has = True
            continue
        if ch.isspace() and not inq:
            if cur or has:
                args.append("".join(cur))
                cur, has = [], False
            continue
        cur.append(ch)
    if cur or has:
        args.append("".join(cur))
    return args


def parse_flowseal2_bat(preset_path: Path, fs2_dir: Path | None = None) -> list:
    """Превращает .bat-пресет Flowseal 2.0.0 в список аргументов winws2.

    Значения по умолчанию как у Flowseal при выключенных доп. функциях:
    GameFilter = порт 12 (заглушка), YouTube WS выключен. Пути к lua/ и lists/
    подставляются АБСОЛЮТНЫЕ (как в родных .bat Flowseal, где %~dp0lists\\ —
    абсолютный путь): winws2 не открывает ipset/hostlist по относительным путям
    с «..». Аргументы с пробелами заключаются в одинарные кавычки (как --name=).
    """
    preset_path = Path(preset_path)
    fs2 = Path(fs2_dir) if fs2_dir else preset_path.parent.parent
    base = fs2.resolve().as_posix().rstrip("/")
    text = _join_bat_continuations(preset_path.read_text(encoding="utf-8", errors="replace"))
    cmd = None
    for line in text.splitlines():
        m = _BAT_WINWS2_RE.search(line)
        if m and "--wf-" in m.group(1):
            cmd = m.group(1)
            break
    if cmd is None:
        raise ValueError("в .bat не найдена команда запуска winws2.exe")
    subs = {
        "%~dp0": base + "/", "%BIN%": base + "/bin/", "%LISTS%": base + "/lists/", "%LUA%": base + "/lua/",
        "%GameFilterTCP%": "12", "%GameFilterUDP%": "12", "%GameFilter%": "12",
        "%YoutubeWSOptions%": "", "%YoutubeWSProfile%": "", "%YoutubeWSActions%": "",
        "%YoutubeWSExtra%": "", "..\\lua\\": base + "/lua/", "..\\lists\\": base + "/lists/",
    }
    for k, v in subs.items():
        cmd = cmd.replace(k, v)
    args = []
    for tok in _split_win_args(cmd):
        tok = tok.strip().lstrip("^")
        if not tok or _BAT_VAR_RE.search(tok):
            continue
        # один аргумент на строку конфига winws2: пробелы внутри — в одинарных кавычках
        if (" " in tok or "\t" in tok or tok.startswith("--name=") and " " in tok) and not (
                tok.startswith("'") and tok.endswith("'")):
            tok = "'" + tok + "'"
        args.append(tok)
    if not args:
        raise ValueError("пустой список аргументов после разбора .bat")
    args = _protect_discord_voice_media(args)
    return strip_udp_443_args(args)


def transform_flowseal2_bat(preset_path: Path, out_path: Path, fs2_dir: Path | None = None) -> Path:
    """Пишет конфиг winws2 (по одному аргументу на строку) из .bat Flowseal 2.0.0."""
    args = parse_flowseal2_bat(preset_path, fs2_dir=fs2_dir)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(args) + "\n", encoding="utf-8", newline="\n")
    return out_path


class RealWinws:
    simulate = False

    def __init__(self, zapret_dir: Path):
        self.zapret_dir = zapret_dir
        self.exe = zapret_dir / "exe" / "winws2.exe"
        self.log_path = DATA_DIR / "winws2.log"
        self.proc = None
        self.pid = None
        self.exe_used = str(self.exe)
        # True, если рабочий winws2 запущен с фильтром, исключающим тестовые порты автоподбора
        self.wf_excl_active = False

    # --- processes ---
    @staticmethod
    def _procs_by_name(name: str):
        if psutil is None:
            return []
        name = name.lower()
        out = []
        for p in psutil.process_iter(["name"]):
            try:
                if (p.info.get("name") or "").lower() == name:
                    out.append(p)
            except Exception:
                pass
        return out

    @staticmethod
    def _is_tunetest_proc(p) -> bool:
        """Тестовый winws2 автоподбора (configs\\tunetest\\...) — не рабочий движок."""
        try:
            return "tunetest" in " ".join(p.cmdline() or []).lower()
        except Exception:
            return False

    def kill_winws(self, wait=1.5):
        procs = self._procs_by_name("winws2.exe")
        for p in procs:
            try:
                p.kill()
            except Exception:
                pass
        if procs:
            deadline = time.time() + wait
            while time.time() < deadline:
                if not self._procs_by_name("winws2.exe"):
                    break
                time.sleep(0.05)
        self.proc = None
        self.pid = None
        self.wf_excl_active = False

    def official_gui_running(self) -> bool:
        return bool(self._procs_by_name("zapret.exe"))

    def kill_official(self) -> bool:
        killed = False
        for p in self._procs_by_name("zapret.exe"):
            try:
                p.kill()
                killed = True
            except Exception:
                pass
        self.kill_winws()
        return killed

    def is_running(self) -> bool:
        if self.proc is not None:
            if self.proc.poll() is None:
                return True
            self.proc = None
            self.pid = None
        return any(not self._is_tunetest_proc(p) for p in self._procs_by_name("winws2.exe"))

    def log_tail(self, n=6) -> str:
        try:
            txt = self.log_path.read_text(encoding="utf-8", errors="replace")
            lines = [l.strip() for l in txt.splitlines() if l.strip()]
            return " | ".join(lines[-n:])[:400]
        except Exception:
            return ""

    def _vpn_udp_ports(self) -> list:
        cb = getattr(self, "vpn_ports_cb", None)
        if cb is None:
            return []
        try:
            return [int(p) for p in (cb() or []) if str(p).isdigit()]
        except Exception:
            return []

    def start(self, preset_path: Path, cid: str, cand: dict | None = None, overrides=None):
        kind = (cand or {}).get("kind") or "preset"
        exe = self.exe
        workdir = self.zapret_dir
        cfg_path = CONFIG_DIR / f"{cid}.txt"
        vpn_ports = self._vpn_udp_ports()
        try:
            if kind == "flowseal2":
                fs2 = flowseal2_dir()
                if fs2 is None:
                    return False, "не найден рантайм Flowseal 2.0.0 (flowseal2\\bin\\winws2.exe)"
                exe = fs2 / "bin" / "winws2.exe"
                workdir = fs2 / "bin"
                base_args = parse_flowseal2_bat(preset_path, fs2_dir=fs2)
                if overrides or vpn_ports:
                    composed = strip_udp_443_args(orch.compose_config(base_args, overrides or []))
                    if vpn_ports:
                        composed = orch.exclude_udp_ports(composed, vpn_ports, cwd=workdir, out_dir=CONFIG_DIR)
                    cfg_path.parent.mkdir(parents=True, exist_ok=True)
                    cfg_path.write_text(orch.format_config(composed), encoding="utf-8", newline="\n")
                    cfg = cfg_path
                else:
                    cfg = transform_flowseal2_bat(preset_path, cfg_path, fs2_dir=fs2)
            else:
                if overrides or vpn_ports:
                    base_args = orch.read_preset_args(preset_path)
                    composed = strip_udp_443_args(orch.compose_config(base_args, overrides or []))
                    if vpn_ports:
                        composed = orch.exclude_udp_ports(composed, vpn_ports, cwd=workdir, out_dir=CONFIG_DIR)
                    cfg_path.parent.mkdir(parents=True, exist_ok=True)
                    cfg_path.write_text(orch.format_config(composed), encoding="utf-8", newline="\n")
                    cfg = cfg_path
                else:
                    cfg = transform_preset(preset_path, cfg_path)
        except Exception as e:  # noqa: BLE001
            return False, f"ошибка подготовки конфига: {e}"
        if not exe.is_file():
            return False, f"не найден {exe}"
        try:
            # рабочий winws2 не должен перехватывать тестовые порты автоподбора
            _inject_live_wf_filter(cfg)
        except Exception:
            pass
        self.kill_official() if self.official_gui_running() else None
        self.kill_winws()
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        flags = 0x08000000 if os.name == "nt" else 0  # CREATE_NO_WINDOW

        def _launch(cfg_to_run: Path):
            try:
                logf = open(self.log_path, "wb")
            except Exception:
                logf = subprocess.DEVNULL
            try:
                return subprocess.Popen([str(exe), "@" + str(cfg_to_run)], cwd=str(workdir),
                                        stdout=logf, stderr=subprocess.STDOUT, creationflags=flags)
            finally:
                try:
                    if logf is not subprocess.DEVNULL:
                        logf.close()
                except Exception:
                    pass

        try:
            p = _launch(cfg)
        except Exception as e:  # noqa: BLE001
            return False, f"не удалось запустить winws2: {e}"
        self.exe_used = str(exe)
        self.proc = p
        self.pid = p.pid
        time.sleep(0.95)
        if p.poll() is not None:
            err = self.log_tail() or f"winws2 завершился с кодом {p.returncode}"
            # Сборка winws2 могла не принять --wf-raw-filter (изоляция тестовых портов
            # автоподбора) — пробуем запустить без него, чтобы движок точно работал.
            try:
                _strip_live_wf_filter(cfg)
                p = _launch(cfg)
                self.proc = p
                self.pid = p.pid
                time.sleep(0.95)
                if p.poll() is None:
                    self.wf_excl_active = False
                    return True, ""
                err = self.log_tail() or err
            except Exception:  # noqa: BLE001
                pass
            self.proc = None
            self.pid = None
            self.wf_excl_active = False
            return False, err
        self.wf_excl_active = True
        return True, ""

    def stop_ours(self):
        # Останавливаем только СВОЙ процесс winws2, не трогая чужие
        # (например, winws2, запущенный официальным GUI).
        if self.proc is not None:
            try:
                if self.proc.poll() is None:
                    self.proc.terminate()
                    try:
                        self.proc.wait(timeout=1.2)
                    except Exception:
                        self.proc.kill()
            except Exception:
                pass
        self.proc = None
        self.pid = None
        self.wf_excl_active = False

    def start_orchestra(self, cfg_path: Path):
        """Запуск официального оркестратора Zapret (winws2 @orchestra.runtime.txt)."""
        exe = self.exe
        if not exe.is_file():
            return False, f"не найден {exe}"
        if not Path(cfg_path).is_file():
            return False, f"не найден конфиг оркестратора: {cfg_path}"
        if self.official_gui_running():
            self.kill_official()
        self.kill_winws()
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        try:
            logf = open(self.log_path, "wb")
        except Exception:
            logf = subprocess.DEVNULL
        flags = 0x08000000 if os.name == "nt" else 0
        try:
            p = subprocess.Popen([str(exe), "@" + str(cfg_path)], cwd=str(self.zapret_dir),
                                 stdout=logf, stderr=subprocess.STDOUT, creationflags=flags)
        except Exception as e:  # noqa: BLE001
            return False, f"не удалось запустить winws2 (оркестратор): {e}"
        finally:
            try:
                if logf is not subprocess.DEVNULL:
                    logf.close()
            except Exception:
                pass
        self.exe_used = str(exe)
        self.proc = p
        self.pid = p.pid
        time.sleep(1.1)
        if p.poll() is not None:
            err = self.log_tail() or f"winws2 завершился с кодом {p.returncode}"
            self.proc = None
            self.pid = None
            return False, err
        self.wf_excl_active = False
        return True, ""


class _TestWinws:
    """Изолированный winws2 для проверки одного кандидата во время автоподбора.

    Не трогает рабочий winws2 и захватывает WinDivert'ом только пакеты тестовых локальных
    портов [lo..hi], поэтому обход блокировок для остального трафика продолжает работать."""

    def __init__(self, zapret_dir: Path, slot: int):
        self.zapret_dir = Path(zapret_dir)
        self.slot = int(slot)
        self.proc = None
        self.log_path = DATA_DIR / f"winws2_tune_w{self.slot}.log"
        self._tmp_files = []

    def _log_tail(self, n: int = 4) -> str:
        try:
            lines = [l.strip() for l in self.log_path.read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
            return " | ".join(lines[-n:])[:300]
        except Exception:
            return ""

    def start(self, preset_path: Path, cand: dict, lo: int, hi: int, job: str = "0"):
        kind = (cand or {}).get("kind") or "preset"
        if kind == "flowseal2":
            fs2 = flowseal2_dir()
            if fs2 is None:
                return False, "не найден рантайм Flowseal 2.0.0 (flowseal2\\bin\\winws2.exe)"
            exe = fs2 / "bin" / "winws2.exe"
            workdir = fs2 / "bin"
        else:
            fs2 = None
            exe = self.zapret_dir / "exe" / "winws2.exe"
            workdir = self.zapret_dir
        if not exe.is_file():
            return False, f"не найден {exe}"
        TUNE_TEST_DIR.mkdir(parents=True, exist_ok=True)
        src_cfg = TUNE_TEST_DIR / f"src_w{self.slot}_{job}.txt"
        dst_cfg = TUNE_TEST_DIR / f"test_w{self.slot}_{job}.txt"
        try:
            if kind == "flowseal2":
                transform_flowseal2_bat(Path(preset_path), src_cfg, fs2_dir=fs2)
            else:
                transform_preset(Path(preset_path), src_cfg)
            _write_test_config(src_cfg, dst_cfg, lo, hi)
            self._tmp_files = [src_cfg, dst_cfg]
        except Exception as e:  # noqa: BLE001
            return False, f"ошибка подготовки конфига: {e}"
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        try:
            logf = open(self.log_path, "wb")
        except Exception:
            logf = subprocess.DEVNULL
        flags = 0x08000000 if os.name == "nt" else 0
        try:
            p = subprocess.Popen([str(exe), "@" + str(dst_cfg)], cwd=str(workdir),
                                 stdout=logf, stderr=subprocess.STDOUT, creationflags=flags)
        except Exception as e:  # noqa: BLE001
            return False, f"не удалось запустить тестовый winws2: {e}"
        finally:
            try:
                if logf is not subprocess.DEVNULL:
                    logf.close()
            except Exception:
                pass
        self.proc = p
        time.sleep(0.9)
        if p.poll() is not None:
            err = self._log_tail()
            self.proc = None
            return False, err or f"winws2 завершился с кодом {p.returncode}"
        return True, ""

    def stop(self):
        p = self.proc
        self.proc = None
        if p is not None:
            try:
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=1.2)
                    except Exception:
                        p.kill()
            except Exception:
                pass
        for f in self._tmp_files:
            try:
                f.unlink()
            except Exception:
                pass
        self._tmp_files = []


class FakeWinws:
    simulate = True

    def __init__(self, zapret_dir: Path):
        self.zapret_dir = zapret_dir
        self.proc = None
        self.pid = None
        self.active = None

    def kill_winws(self, wait=0):
        self.pid = None
        self.proc = None

    def official_gui_running(self):
        return False

    def kill_official(self):
        return False

    def is_running(self):
        return self.pid is not None

    def start(self, preset_path: Path, cid: str, cand: dict | None = None, overrides=None):
        self.pid = 10000 + (abs(hash(cid)) % 5000)
        self.proc = None
        self.active = cid
        self.last_overrides = overrides or []
        return True, ""

    def start_orchestra(self, cfg_path: Path):
        self.pid = 10000 + (abs(hash("orchestra")) % 5000)
        self.proc = None
        self.active = "orchestra"
        self.last_overrides = []
        return True, ""

    def stop_ours(self):
        self.pid = None
        self.proc = None


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

# Порядок важен: проверяется первое вхождение подстроки.
SIM_QUALITY = {
    "orchestra": 0.95,  # официальный оркестратор Zapret (исправленный orchestra runtime)
    "v3_hybrid": 0.99,
    "tryapochka_v3_optimized": 0.96,
    "tryapochka_v3": 0.98,
    "tryapochka_v2": 0.55,
    "tryapochka": 0.45,
    "hostfakesplit_multi_syndata": 0.70,
    "hostfakesplit": 0.93,
    "v3_2": 0.88,
    "multisplit_sni": 0.84,
    "fake_tls_auto_11": 0.78,
    "multidisorder_complex": 0.74,
    "ytdisbystro_3_4_v1": 0.66,
    "v1": 0.62,
    "multisplit_stun": 0.58,
    "discord_urgent_sni": 0.52,
    "v3_1": 0.46,
    "v2": 0.40,
}

# Пресеты официального Flowseal 1.10.3, адаптированные под профили ZapretGUI
# (лежат в presets/winws2_builtin как «general ... 1.10.3 (game filter).txt»).
FLOWSEAL_ORDER = [
    "general", "ALT1", "ALT2", "ALT3", "ALT4", "ALT5", "ALT6", "ALT7", "ALT8",
    "ALT9", "ALT10", "ALT11", "ALT12", "ALT13", "EXP",
    "FAKE TLS AUTO", "FAKE TLS AUTO ALT", "FAKE TLS AUTO ALT2", "FAKE TLS AUTO ALT3",
    "SIMPLE FAKE", "SIMPLE FAKE ALT", "SIMPLE FAKE ALT2",
]
FLOWSEAL_SIM_QUALITY = {
    "general": 0.92, "alt1": 0.86, "alt2": 0.83, "alt3": 0.88, "alt4": 0.80,
    "alt5": 0.76, "alt6": 0.72, "alt7": 0.79, "alt8": 0.85, "alt9": 0.74,
    "alt10": 0.81, "alt11": 0.87, "alt12": 0.77, "alt13": 0.89, "exp": 0.75,
    "fake tls auto": 0.82, "fake tls auto alt": 0.91, "fake tls auto alt2": 0.84,
    "fake tls auto alt3": 0.86, "simple fake": 0.71, "simple fake alt": 0.78,
    "simple fake alt2": 0.76,
}
_FLOWSEAL_DESC_RE = re.compile(r"^Flowseal\s+1\.10\.3\s+(.+?),\s*adapted", re.I)
_FLOWSEAL_ORDER_IDX = {name.lower(): i for i, name in enumerate(FLOWSEAL_ORDER)}

# Flowseal 2.0.0: 24 .bat-пресета из официального релиза, со своим рантаймом
# (flowseal2\\bin\\winws2.exe, flowseal2\\lua, flowseal2\\lists). .bat разбирается
# на аргументы winws2 при запуске (parse_flowseal2_bat).
FLOWSEAL2_ORDER = [
    "general", "ALT", "ALT2", "ALT3", "ALT4", "ALT5", "ALT6", "ALT7", "ALT8", "ALT9",
    "ALT10", "ALT11", "ALT12", "ALT13", "ALT14", "EXP",
    "FAKE TLS AUTO", "FAKE TLS AUTO ALT", "FAKE TLS AUTO ALT2", "FAKE TLS AUTO ALT3", "FAKE TLS AUTO ALT4",
    "SIMPLE FAKE", "SIMPLE FAKE ALT", "SIMPLE FAKE ALT2",
]
FLOWSEAL2_SIM_QUALITY = {
    "general": 0.94, "alt": 0.90, "alt2": 0.86, "alt3": 0.89, "alt4": 0.83, "alt5": 0.78,
    "alt6": 0.74, "alt7": 0.81, "alt8": 0.87, "alt9": 0.76, "alt10": 0.82, "alt11": 0.88,
    "alt12": 0.79, "alt13": 0.90, "alt14": 0.85, "exp": 0.77,
    "fake tls auto": 0.84, "fake tls auto alt": 0.91, "fake tls auto alt2": 0.85,
    "fake tls auto alt3": 0.87, "fake tls auto alt4": 0.82,
    "simple fake": 0.73, "simple fake alt": 0.80, "simple fake alt2": 0.78,
}
_FLOWSEAL2_ORDER_IDX = {name.lower(): i for i, name in enumerate(FLOWSEAL2_ORDER)}
_FLOWSEAL2_STEM_RE = re.compile(r"^general(?:\s*\((.+)\))?$", re.I)


def _flowseal2_name(bat: Path) -> str | None:
    m = _FLOWSEAL2_STEM_RE.match(bat.stem.strip())
    if not m:
        return None
    return (m.group(1) or "general").strip()


def _community_sim_quality(name: str) -> float:
    """Детерминированная «качество» для симуляции (0.60–0.89), чтобы сообщество не всегда выигрывало."""
    s = sum((i + 1) * ord(ch) for i, ch in enumerate(str(name).lower()))
    return round(0.60 + (s % 30) / 100.0, 2)


_voice_cache = {"t": 0.0, "active": False, "info": ""}
_VOICE_UDP_RANGES = ((19294, 19344), (50000, 50100))
_DISCORD_NAMES = ("discord.exe", "discordptb.exe", "discordcanary.exe")


def detect_voice_call(max_age: float = 3.0) -> tuple:
    """Эвристика активного голосового звонка Discord (UDP к портам голосового диапазона
    или любой UDP-сокет процесса Discord). Результат кэшируется на несколько секунд."""
    now = time.time()
    if now - _voice_cache["t"] < max_age:
        return _voice_cache["active"], _voice_cache["info"]
    active, info = False, ""
    if psutil is not None:
        try:
            discord_pids = set()
            for p in psutil.process_iter(["name"]):
                try:
                    if (p.info.get("name") or "").lower() in _DISCORD_NAMES:
                        discord_pids.add(p.pid)
                except Exception:
                    continue
            for c in psutil.net_connections(kind="udp"):
                try:
                    r = c.raddr
                    if not r:
                        continue
                    port = getattr(r, "port", None)
                    if port is None and isinstance(r, (tuple, list)) and len(r) >= 2:
                        port = r[1]
                    if not port:
                        continue
                    if c.pid in discord_pids and port != 53:
                        active, info = True, f"UDP :{port} (Discord)"
                        break
                    if any(lo <= port <= hi for lo, hi in _VOICE_UDP_RANGES):
                        active, info = True, f"UDP :{port}"
                        break
                except Exception:
                    continue
        except Exception:
            pass
    _voice_cache.update({"t": now, "active": active, "info": info})
    return active, info


_GAME_CACHE = {"t": 0.0, "name": ""}
# Игры, у которых перезапуск winws2 рвёт загрузку ресурсов: Roblox Player качает скины/GUI/ассеты
# с fts.rbxcdn.com по HTTP/3 (QUIC, UDP 443) и HTTPS; смена стратегии/остановка winws2 посреди
# загрузки оставляет запросы висеть (в логах Roblox: ngtcp2 ERR_DRAINING, timeout 60 с с 0 байт).
_GAME_PROCESS_NAMES = {"robloxplayerbeta.exe": "Roblox"}


def detect_running_game(max_age: float = 3.0) -> str:
    """Имя запущенной игры, чувствительной к перезапускам winws2 (сейчас Roblox Player), или ''."""
    now = time.time()
    if now - _GAME_CACHE["t"] < max_age:
        return _GAME_CACHE["name"]
    name = ""
    if psutil is not None:
        try:
            for p in psutil.process_iter(["name"]):
                try:
                    nm = (p.info.get("name") or "").lower()
                except Exception:
                    continue
                if nm in _GAME_PROCESS_NAMES:
                    name = _GAME_PROCESS_NAMES[nm]
                    break
        except Exception:
            pass
    _GAME_CACHE.update({"t": now, "name": name})
    return name


class Engine:
    def __init__(self, zapret_dir: Path = DEFAULT_ZAPRET_DIR, simulate: bool = False):
        self.zapret_dir = Path(zapret_dir)
        self.simulate = simulate
        self.admin = is_user_admin()
        self.allow_control = bool(simulate or self.admin)
        self.lock = threading.RLock()
        self._stop = threading.Event()
        self._cancel_tuning = threading.Event()
        self._diag_lock = threading.Lock()
        # сериализует остановку/запуск winws2 (apply_candidate, монитор, отмена подбора, оркестратор):
        # без него монитор мог перезапустить winws2 в момент между kill и start и убить только что
        # запущенный процесс (наблюдалось при отмене подбора: «Не удалось вернуть активную стратегию»)
        self._engine_lock = threading.RLock()
        self._prober = Prober()
        self._tuning_thread = None
        self._monitor_thread = None
        self._diagnostic_thread = None
        self._dns_init_done = threading.Event()
        if simulate:
            self._dns_init_done.set()

        self.winws = FakeWinws(self.zapret_dir) if simulate else RealWinws(self.zapret_dir)
        self._tg_start_lock = threading.Lock()
        self._tg_retry_at = 0.0
        from autostart import AutostartManager
        from dns_manager import DnsManager
        from tgproxy import TgProxyManager
        from warp import WarpManager
        self.dns = DnsManager(self.zapret_dir, DATA_DIR, log_cb=self.add_log, simulate=simulate)
        self.tgproxy = TgProxyManager(DATA_DIR, log_cb=self.add_log, simulate=simulate)
        self.autostart = AutostartManager(log_cb=self.add_log, simulate=simulate)
        self.warp = WarpManager(DATA_DIR, log_cb=self.add_log, simulate=simulate,
                                app_dir=APP_DIR, resource_dir=RESOURCE_DIR)
        # winws2 не должен перехватывать UDP-порт endpoint'а активного WARP/Amnezia-туннеля
        try:
            self.winws.vpn_ports_cb = self._active_vpn_udp_ports
        except Exception:
            pass
        self.last_update = None
        self.update_progress = {"running": False, "stage": "", "percent": 0, "downloaded": 0, "total": 0,
                                "message": "", "error": "", "version": ""}
        self.candidates = self._discover_candidates()
        self.state = self._initial_state()
        self._load_persisted()
        # аналитика (анонимная, отправляется только после явного согласия пользователя)
        self.analytics = (_analytics_mod.AnalyticsManager(DATA_DIR, APP_VERSION, log_cb=self.add_log,
                                                          simulate=simulate) if _analytics_mod else None)
        try:
            if self.analytics is not None:
                self.analytics.set_endpoint(str(self.state["settings"].get("analytics_url") or ""))
        except Exception:
            pass
        # per-host оркестратор: правила для конкретных доменов/IP + поток подбора под хост
        self.orch_hosts: dict = {}
        self._orch_hosts_path = DATA_DIR / "orchestrator.json"
        self._load_orch_hosts()
        self._host_lock = threading.Lock()
        self._host_running = False
        self._host_cancel = threading.Event()
        self._host_status = {"running": False, "host": "", "stage": "", "index": 0, "total": 0,
                             "current": "", "results": []}
        self._host_thread = None
        self._host_touched = False
        if not self.candidates and not simulate:
            # на всякий случай: если ничего не нашли — всё равно покажем предупреждение
            pass

    # ---------- candidates ----------
    @staticmethod
    def _preset_head(f: Path) -> tuple:
        """(имя из «# Preset:», описание из «# Description:») — только по первым строкам."""
        preset_name, desc = "", ""
        try:
            lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
        except Exception:
            return preset_name, desc
        for line in lines[:12]:
            if line.startswith("# Preset:") and not preset_name:
                preset_name = line[len("# Preset:"):].strip()
            elif line.startswith("# Description:") and not desc:
                desc = line[len("# Description:"):].strip()
        return preset_name, desc

    def _discover_candidates(self) -> list:
        out = []
        seen = set()

        def add(f: Path, src: str, group: int, prio: int, order: int = 0, display: str = "",
                sim_quality=None, cid_prefix: str = "", extra: dict | None = None):
            stem = f.stem
            base_name = stem
            if base_name.startswith("ALL TCP & UDP "):
                base_name = base_name[len("ALL TCP & UDP "):]
            cid = "".join(ch.lower() if ch.isalnum() else "_" for ch in base_name)
            cid = "_".join(x for x in cid.split("_") if x)
            cid = cid_prefix + cid
            if cid in seen:
                return
            seen.add(cid)
            preset_name, desc = self._preset_head(f)
            shown = display or base_name
            if not display:
                dn = preset_name
                if dn.startswith("ALL TCP & UDP "):
                    dn = dn[len("ALL TCP & UDP "):]
                if dn:
                    shown = dn
            item = {
                "id": cid, "name": shown, "preset": str(f),
                "source": src, "prio": prio, "group": group, "order": order,
                "sim_quality": sim_quality, "exists": f.is_file(),
            }
            if extra:
                item.update(extra)
            out.append(item)

        # 1) свои пресеты (в сборке — рядом с exe и внутри exe)
        custom_dirs = [PRESETS_DIR]
        ext_presets = APP_DIR / "presets"
        if ext_presets != PRESETS_DIR:
            custom_dirs.append(ext_presets)
        for cdir in custom_dirs:
            if cdir.is_dir():
                for f in sorted(cdir.glob("*.txt")):
                    add(f, "custom", group=0, prio=0)
        # 2) ваши by tryapochka из presets\winws2
        user_dir = self.zapret_dir / "presets" / "winws2"
        if user_dir.is_dir():
            for f in sorted(user_dir.glob("by tryapochka*.txt")):
                fl = f.name.lower()
                prio = 1 if "optimized" in fl else 2 if "v3" in fl else 3
                add(f, "user", group=1, prio=prio)
        # 3) Flowseal 2.0.0 (.bat-пресеты из flowseal2\presets)
        fs2 = flowseal2_dir()
        if fs2 is not None:
            pdir = fs2 / "presets"
            for f in sorted(pdir.glob("*.bat")):
                base = _flowseal2_name(f)
                if not base:
                    continue
                key = base.lower()
                order = _FLOWSEAL2_ORDER_IDX.get(key, 50)
                add(f, "flowseal2", group=2, prio=4, order=order,
                    display=f"Flowseal 2.0.0 · {base}",
                    sim_quality=FLOWSEAL2_SIM_QUALITY.get(key, 0.75),
                    cid_prefix="flowseal2_", extra={"kind": "flowseal2"})
        builtin = self.zapret_dir / "presets" / "winws2_builtin"
        if builtin.is_dir():
            # 4) официальные пресеты Flowseal 1.10.3 (адаптированные под ZapretGUI)
            for f in sorted(builtin.glob("general*1.10.3*.txt")):
                preset_name, desc = self._preset_head(f)
                m = _FLOWSEAL_DESC_RE.match(desc)
                if not m:
                    continue
                base = m.group(1).strip()  # например «ALT1», «FAKE TLS AUTO ALT2» или «general»
                key = base.lower()
                short = key[len("general "):] if key.startswith("general ") else key
                order = _FLOWSEAL_ORDER_IDX.get(key, 50)
                display = f"Flowseal · {base} (1.10.3)"
                add(f, "flowseal", group=3, prio=4, order=order, display=display,
                    sim_quality=FLOWSEAL_SIM_QUALITY.get(short, 0.65), cid_prefix="flowseal_")
            # 4b) пресеты сообщества/с форума (Preset X, Universal V5, Default v*, Gaming, Ростелеком,
            #     Flowseal 2.47/1.9.x и др.) — все прочие файлы из winws2_builtin
            order = 0
            for f in sorted(builtin.glob("*.txt")):
                if f.name.startswith("ALL TCP"):
                    continue
                _pn, desc = self._preset_head(f)
                if _FLOWSEAL_DESC_RE.match(desc) and "1.10.3" in f.name:
                    continue  # уже добавлен как Flowseal 1.10.3
                base = re.sub(r"\s*\(game filter\)\s*$", "", f.stem, flags=re.I).strip() or f.stem
                add(f, "community", group=4, prio=4, order=order, display=f"Сообщество · {base}",
                    sim_quality=_community_sim_quality(base), cid_prefix="community_")
                order += 1
            # 5) универсальные встроенные ALL TCP & UDP *
            for f in sorted(builtin.glob("ALL TCP*.txt")):
                add(f, "builtin", group=5, prio=5)
        # свои — в начало (v3-hybrid первым), затем ваши, Flowseal 2.0.0, Flowseal 1.10.3,
        # пресеты сообщества, встроенные
        out.sort(key=lambda c: (c.get("group", 5), c.get("prio", 5), c.get("order", 0), c["name"].lower()))
        return out

    def _cand(self, cid):
        for c in self.candidates:
            if c["id"] == cid:
                return c
        return None

    # ---------- state ----------
    def _initial_state(self):
        return {
            "meta": {"version": APP_VERSION, "app_dir": str(APP_DIR), "data_dir": str(DATA_DIR),
                     "zapret_dir": str(self.zapret_dir), "simulate": self.simulate, "frozen": FROZEN},
            "status": {"admin": self.admin, "can_control": self.allow_control,
                       "official_gui_running": False, "winws2_running": False,
                       "winws2_pid": None, "active_id": None, "mode": "idle", "engine_off": False},
            "settings": {"monitor_enabled": True, "monitor_interval": 45,
                         "auto_retune": True, "auto_apply_on_start": True,
                         "engine_mode": "winws2", "voice_guard": True},
            "candidates": [{"id": c["id"], "name": c["display_name"] if "display_name" in c else c["name"],
                            "preset": str(Path(c["preset"]).name) if c["preset"] else c["name"],
                            "source": c["source"]} for c in self.candidates],
            "tuning": {"running": False, "reason": "", "started_at": None, "finished_at": None,
                       "current_index": 0, "total": len(self.candidates), "current_name": "",
                       "active_names": [], "done_count": 0,
                       "results": [], "best_id": None, "cancelled": False},
            "monitor": {"health": 0, "baseline": 0, "score": 0, "last_check": None,
                        "next_check": None, "consecutive_bad": 0, "cooldown_until": 0,
                        "probes": [], "history": [], "degraded_reason": "",
                        "last_result": {}, "checks": 0, "retunes": 0, "accepted_fail_ids": []},
            "diagnostics": {"running": False, "at": None, "probes": [], "summary": None},
            "orchestrator": {"active": False, "mode": "winws2", "pool": [], "pos": 0, "switches": 0,
                             "retunes": 0, "locked": False, "candidate": "", "journal": []},
            "log": [],
        }

    def _load_persisted(self):
        if not STATE_FILE.is_file():
            return
        try:
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            return
        with self.lock:
            for k in ("settings",):
                if isinstance(data.get(k), dict):
                    self.state[k].update({kk: data[k][kk] for kk in self.state[k] if kk in data[k]})
            active = data.get("active_id")
            if active and self._cand(active):
                self.state["status"]["active_id"] = active
            if isinstance(data.get("tuning_results"), list):
                self.state["tuning"]["results"] = data["tuning_results"]
                self.state["tuning"]["best_id"] = data.get("best_id")
            mon = data.get("monitor")
            if isinstance(mon, dict):
                for k in ("baseline", "score", "health", "history", "checks", "retunes",
                          "probes", "last_result", "last_check", "accepted_fail_ids"):
                    if k in mon:
                        self.state["monitor"][k] = mon[k]
            orch = data.get("orchestrator")
            if isinstance(orch, dict):
                for k in ("pool", "pos", "switches", "retunes", "locked", "candidate", "journal"):
                    if k in orch:
                        self.state["orchestrator"][k] = orch[k]
        # движок из настроек
        with self.lock:
            mode = self.state["settings"].get("engine_mode") or "winws2"
            self.state["orchestrator"]["mode"] = mode
            self.state["orchestrator"]["active"] = (mode == "orchestrator")

    def _persist(self):
        with self.lock:
            orch = self.state["orchestrator"]
            data = {
                "settings": self.state["settings"],
                "active_id": self.state["status"]["active_id"],
                # пробы не сохраняем: они нужны только в текущем снапшоте и сильно раздувают файл
                "tuning_results": [{k: v for k, v in r.items() if k != "probes"}
                                   for r in self.state["tuning"]["results"]],
                "best_id": self.state["tuning"]["best_id"],
                "monitor": {k: self.state["monitor"].get(k) for k in
                            ("baseline", "score", "health", "history", "checks", "retunes",
                             "probes", "last_result", "last_check", "accepted_fail_ids")},
                "orchestrator": {k: orch.get(k) for k in
                                 ("pool", "pos", "switches", "retunes", "locked", "candidate", "journal")},
            }
        try:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            tmp = STATE_FILE.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(tmp, STATE_FILE)
        except Exception:
            pass

    def add_log(self, level: str, msg: str):
        entry = {"t": time.time(), "level": level, "msg": msg}
        with self.lock:
            self.state["log"].append(entry)
            if len(self.state["log"]) > 500:
                del self.state["log"][:len(self.state["log"]) - 500]
        try:
            print(f"[{time.strftime('%H:%M:%S')}] [{level}] {msg}", flush=True)
        except Exception:
            pass

    # ---------- snapshot ----------
    def snapshot(self) -> dict:
        with self.lock:
            snap = copy.deepcopy(self.state)
            for r in snap["tuning"].get("results") or []:
                r.pop("probes", None)  # не гоним мегабайты проб в UI на каждый опрос
        snap["meta"]["admin"] = self.admin
        snap["status"]["admin"] = self.admin
        snap["status"]["can_control"] = self.allow_control
        if self.simulate:
            snap["status"]["winws2_running"] = self.winws.is_running()
            snap["status"]["winws2_pid"] = self.winws.pid
            snap["status"]["official_gui_running"] = False
        else:
            try:
                snap["status"]["official_gui_running"] = self.winws.official_gui_running()
                snap["status"]["winws2_running"] = self.winws.is_running()
                snap["status"]["winws2_pid"] = self.winws.pid
            except Exception:
                pass
        try:
            snap["dns"] = self.dns.snapshot()
        except Exception as e:
            snap["dns"] = {"error": str(e)}
        try:
            snap["tgproxy"] = self.tgproxy.snapshot()
        except Exception as e:
            snap["tgproxy"] = {"error": str(e)}
        try:
            snap["autostart"] = self.autostart.status()
        except Exception as e:
            snap["autostart"] = {"supported": False, "exists": False, "error": str(e), "task": ""}
        try:
            snap["warp"] = self.warp.snapshot()
        except Exception as e:
            snap["warp"] = {"error": str(e)}
        try:
            import updater as _upd
            repo = _upd.GITHUB_REPO
        except Exception:
            repo = ""
        snap["update"] = {"current": APP_VERSION, "repo": repo, "last": self.last_update,
                          "install_supported": bool(self.simulate or (FROZEN and os.name == "nt")),
                          "progress": dict(self.update_progress)}
        # защита звонков Discord: активен ли звонок сейчас
        try:
            vg_enabled = bool(self.state["settings"].get("voice_guard", True))
            if self.simulate:
                vg_active = bool(self.state["settings"].get("_sim_voice_call"))
                vg_reason = "звонок Discord (симуляция)" if vg_active else ""
            elif vg_enabled:
                vg_active, _vi = detect_voice_call(max_age=2.0)
                vg_reason = ("звонок Discord" + (f" ({_vi})" if _vi else "")) if vg_active else ""
            else:
                vg_active, vg_reason = False, ""
            snap["voice_guard"] = {"enabled": vg_enabled, "active": bool(vg_enabled and vg_active),
                                   "reason": vg_reason if vg_enabled else ""}
        except Exception:
            snap["voice_guard"] = {"enabled": True, "active": False, "reason": ""}
        # per-host оркестратор: правила для хостов + статус текущего подбора
        base_cand = self._orch_base_cand()
        base_fam = self._orch_family(base_cand) if base_cand else None
        hosts = []
        try:
            with self.lock:
                items = list(self.orch_hosts.values())
            for o in sorted(items, key=lambda x: str(x.get("host"))):
                hosts.append({
                    "host": o.get("host"), "port": o.get("port", 443), "ips": o.get("ips") or [],
                    "is_ip": bool(o.get("is_ip")), "family": o.get("family"),
                    "strategy_id": o.get("strategy_id"), "strategy_name": o.get("strategy_name"),
                    "mode": o.get("mode", "override"), "ttfb": o.get("ttfb"), "base_ttfb": o.get("base_ttfb"),
                    "h3": o.get("h3"), "status": o.get("status", "ok"), "fails": o.get("fails", 0),
                    "checked_at": o.get("checked_at"), "added_at": o.get("added_at"),
                    "active": bool((o.get("flows") or o.get("mode") == "base") and o.get("family") == base_fam),
                    "rules": [{"proto": f.get("proto"), "pass": bool(f.get("implicit_pass")),
                               "action": " ".join(f.get("action") or [])[:200]} for f in (o.get("flows") or [])],
                })
        except Exception:
            pass
        snap["orchestrator"]["hosts"] = hosts
        try:
            snap["orchestrator"]["official"] = (snap["settings"].get("engine_mode") == "orchestrator")
            snap["orchestrator"]["config"] = self.state["orchestrator"].get("config", "")
            if snap["orchestrator"]["official"]:
                snap["orchestrator"]["events"] = self._orchestra_events_snapshot(40)
        except Exception:
            pass
        try:
            with self._host_lock:
                snap["orchestrator"]["host_tuning"] = copy.deepcopy(self._host_status)
        except Exception:
            snap["orchestrator"]["host_tuning"] = {"running": False}
        # собственная нагрузка (для панели «Производительность»)
        try:
            import psutil as _ps
            _p = _ps.Process()
            _mi = _p.memory_info()
            snap["perf"] = {
                "rss_mb": round(_mi.rss / 1048576.0, 1),
                "private_mb": round(getattr(_mi, "private", _mi.rss) / 1048576.0, 1),
                "proc_cpu": round(_p.cpu_percent(interval=None), 1),
                "sys_cpu": round(_ps.cpu_percent(interval=None), 1),
                "threads": _p.num_threads(),
            }
        except Exception:
            snap["perf"] = None
        snap["now"] = time.time()
        try:
            snap["analytics"] = self.analytics.status() if self.analytics is not None else {
                "consent": "unknown", "queued": 0, "sent_events": 0, "endpoint_set": False}
        except Exception:
            snap["analytics"] = {"consent": "unknown", "queued": 0, "sent_events": 0, "endpoint_set": False}
        return snap

    # ---------- lifecycle ----------
    def _default_start_candidate(self):
        if self.state["settings"].get("engine_mode") == "orchestrator":
            return "orchestra"
        for cid in ("v3_hybrid",):
            if self._cand(cid):
                return cid
        return self.candidates[0]["id"] if self.candidates else None

    def start(self):
        if not self.allow_control:
            self.add_log("warn", "Приложение запущено без прав администратора: управление winws2 и автоподбор недоступны. Доступна только диагностика текущей сети.")
        else:
            self.add_log("info", f"ZapTune {APP_VERSION} запущен ({'симуляция' if self.simulate else 'боевой режим'}, "
                                 f"движок: {'Оркестратор' if self.state['settings'].get('engine_mode') == 'orchestrator' else 'winws2'})")
            with self.lock:
                auto = bool(self.state["settings"].get("auto_apply_on_start", True))
                active = self.state["status"]["active_id"]
            if auto:
                mode = self.state["settings"].get("engine_mode") or "winws2"
                if mode == "orchestrator":
                    target = "orchestra"
                else:
                    target = active if (active and self._cand(active)) else self._default_start_candidate()
                if target:
                    if (not self.simulate and target != "orchestra" and self.winws.is_running()
                            and active == target):
                        self.add_log("info", "Автозапуск движка: winws2 уже активен с этой стратегией")
                    else:
                        threading.Thread(target=self._startup_apply, args=(target,), daemon=True).start()
        self._monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._monitor_thread.start()
        # чтение DNS-адаптеров (PowerShell) — в фоне, чтобы не задерживать показ окна
        if self.simulate:
            self._dns_init_done.set()
        else:
            threading.Thread(target=self._dns_initial_refresh, daemon=True, name="zaptune-dns-init").start()
        threading.Thread(target=self._dns_watch_loop, daemon=True, name="zaptune-dns-watch").start()
        try:
            if self.analytics is not None:
                self.analytics.start()
                self.analytics.track("app_start", engine_mode=self.state["settings"].get("engine_mode") or "winws2",
                                     admin=bool(self.admin), monitor_enabled=bool(self.state["settings"].get("monitor_enabled")),
                                     active_id=self.state["status"].get("active_id") or "",
                                     dns_provider=(self.dns.config.get("provider") or ""),
                                     dns_encrypted=bool(self.dns.config.get("encrypted")))
        except Exception:
            pass
        threading.Thread(target=self._startup_extras, daemon=True).start()
        self._persist()

    def _dns_watch_loop(self):
        """Следит, чтобы выбранный DNS был реально применён (после перезагрузки, смены сети, сброса DNS
        Windows/VPN, падения dnscrypt-proxy) и применяет его снова. Режим «DNS провайдера (авто)» не трогает."""
        last_sig = None
        last_check = 0.0
        while not self._stop.wait(5.0):
            try:
                if self.simulate or not self.allow_control:
                    continue
                if not self.dns.managed():
                    last_sig = None
                    continue
                if self.dns.applying:
                    continue
                if not self._dns_init_done.is_set():
                    continue  # первичное чтение адаптеров ещё идёт — не запускаем второй PowerShell
                # официальный клиент WARP сам управляет DNS (127.0.2.2/127.0.2.3) — не воюем с ним
                try:
                    wst = str((self.warp.official_status() or {}).get("status") or "").lower()
                except Exception:
                    wst = ""
                if wst in ("connected", "connecting"):
                    last_sig = None
                    continue
                now = time.time()
                enc = bool(self.dns.config.get("encrypted"))
                dnscrypt_dead = enc and not self.dns._dnscrypt_alive()
                sig = self.dns.net_signature()
                first = last_sig is None
                due = first or (sig != last_sig) or (now - last_check >= 90.0) or dnscrypt_dead
                if not due:
                    continue
                last_sig, last_check = sig, now
                # при первой проверке адаптеры уже прочитаны первичным refresh — без лишнего PowerShell
                if self.dns.is_applied(refresh=not first):
                    continue
                self.add_log("info", "DNS: сохранённые настройки DNS не применены в системе — применяю снова "
                                     "(после перезагрузки/смены сети/сброса DNS)")
                ok, err = self.dns.apply_dns()
                if not ok:
                    last_sig = None  # повторить попытку через 5 с (например, сеть ещё не поднялась после входа)
                    self.add_log("warn", f"DNS: автоприменение не удалось — {err}")
            except Exception as e:  # noqa: BLE001
                try:
                    self.add_log("warn", f"DNS: наблюдение за применением — {e}")
                except Exception:
                    pass

    def _dns_initial_refresh(self):
        """Первичное чтение DNS-адаптеров в фоне (не блокирует запуск окна)."""
        time.sleep(0.5)  # даём окну/WebView2 запуститься первыми, PowerShell не спешит
        try:
            self.dns.refresh()
        except Exception:
            pass
        finally:
            self._dns_init_done.set()

    def _startup_extras(self):
        """Автозапуск Telegram-прокси, DNS и WARP (если включены в их настройках)."""
        time.sleep(0.6)
        try:
            self._maybe_start_tgproxy("auto")
        except Exception as e:
            self.add_log("warn", f"Автозапуск Telegram-прокси не удался: {e}")
        try:
            # ждём первичное чтение адаптеров, чтобы не запускать параллельно несколько PowerShell
            self._dns_init_done.wait(timeout=15.0)
            if self.dns.managed():
                self.dns.ensure_applied()
        except Exception as e:
            self.add_log("warn", f"Автоприменение DNS не удалось: {e}")
        try:
            self.warp.ensure_started()
        except Exception as e:
            self.add_log("warn", f"Автозапуск WARP split tunneling не удался: {e}")

    def _startup_apply(self, cid):
        cand = self._cand(cid) if cid != "orchestra" else None
        name = "Оркестратор" if cid == "orchestra" else (cand["name"] if cand else cid)
        self.add_log("info", f"Автозапуск движка: применяю «{name}»…")
        ok, err = self.apply_candidate(cid, reason="startup")
        if not ok:
            self.add_log("err", f"Не удалось применить стратегию при запуске: {err}")

    def _maybe_start_tgproxy(self, reason: str = "auto"):
        """Один потокобезопасный запуск прокси (если включён автозапуск и он не работает)."""
        if self.simulate:
            return
        tg = self.tgproxy
        try:
            if not tg.cfg.get("auto_start") or tg.running or tg.starting:
                return
            # официальный Zapret GUI держит порт 1353 своим прокси — поднимем свой, когда он закроется
            if self.winws.official_gui_running():
                return
        except Exception:
            return
        if not self._tg_start_lock.acquire(blocking=False):
            return
        try:
            if tg.cfg.get("auto_start") and not tg.running and not tg.starting and not self.winws.official_gui_running():
                tg.start(reason=reason)
        finally:
            self._tg_start_lock.release()

    def shutdown(self):
        self._stop.set()
        self._cancel_tuning.set()
        try:
            self._host_cancel.set()
        except Exception:
            pass
        try:
            self.winws.stop_ours()
        except Exception:
            pass
        try:
            if not self.simulate:
                _kill_test_winws()          # не оставлять тестовые winws2 автоподбора после выхода
                _clean_tune_test_dir()
        except Exception:
            pass
        try:
            if self.tgproxy.running or self.tgproxy.starting:
                self.tgproxy.stop()
        except Exception:
            pass
        try:
            self.warp.shutdown()
        except Exception:
            pass
        try:
            # Шифрованный DNS не переживёт остановку dnscrypt-proxy — возвращаем прежние DNS,
            # чтобы не оставить систему без разрешения имён. Настройки (provider/encrypted)
            # при этом сохраняются: при следующем запуске ZapTune (в т.ч. после перезагрузки) DNS
            # применится снова.
            if (not self.simulate and self.dns.config.get("encrypted")
                    and self.dns.config.get("saved_previous")):
                self.add_log("info", "DNS: шифрованный режим остановлен вместе с ZapTune — восстанавливаю прежние DNS "
                                     "(настройки сохранены и применятся при следующем запуске)")
                self.dns.restore_on_exit()
        except Exception:
            pass
        try:
            if self.analytics is not None:
                self.analytics.shutdown()
        except Exception:
            pass
        self._persist()

    # ---------- tuning ----------
    def start_tuning(self, reason="manual"):
        with self.lock:
            if not self.allow_control:
                return False, "Нужны права администратора"
            if (self.state["settings"].get("engine_mode") or "winws2") == "orchestrator":
                return False, ("Оркестратор сам подбирает стратегию под каждое соединение — "
                               "общий перебор стратегий winws2 в этом режиме не используется "
                               "(он нужен только для классического движка winws2)")
            if self.state["tuning"]["running"]:
                return False, "Подбор уже идёт"
            if getattr(self, "_host_running", False):
                return False, "Идёт подбор для хоста — дождитесь завершения"
            if not self.candidates:
                return False, "Нет доступных пресетов-кандидатов"
            if reason == "auto":
                blocked, vreason = self.voice_guard_active()
                if blocked:
                    self.state["monitor"]["next_check"] = time.time() + 20.0
                    self._voice_deferred_log(reason=vreason)
                    return False, "отложено: активен звонок Discord"
                gname = self.game_guard_name()
                if gname:
                    self.state["monitor"]["next_check"] = time.time() + 20.0
                    self._game_deferred_log(gname)
                    return False, "отложено: запущена игра"
            self._cancel_tuning.clear()
            self.state["tuning"] = {
                "running": True, "reason": reason, "started_at": time.time(),
                "finished_at": None, "current_index": 0, "total": len(self.candidates),
                "current_name": "", "active_names": [], "done_count": 0,
                "results": [], "best_id": None, "cancelled": False,
                "pause_until": 0.0, "live_applied": "",
            }
            self.state["status"]["mode"] = "tuning"
            if reason == "auto":
                self.state["monitor"]["retunes"] += 1
                self.state["monitor"]["cooldown_until"] = time.time() + 300
        self.add_log("info", "Запуск автоподбора стратегий" + (" (фоновый переподбор из-за деградации)" if reason == "auto" else ""))
        if not self.simulate:
            # Рабочий winws2 НЕ останавливаем: кандидаты проверяются отдельными тестовыми
            # процессами на своих портах, а рабочий движок исключает эти порты из своего
            # WinDivert-фильтра и продолжает обслуживать весь остальной трафик.
            try:
                with self._engine_lock:
                    if self.winws.official_gui_running():
                        self.winws.kill_official()
                        self.add_log("warn", "Zapret GUI закрыт, чтобы не конфликтовать за winws2")
                        threading.Thread(target=self._maybe_start_tgproxy, args=("auto",), daemon=True).start()
                        aid = self.state["status"].get("active_id")
                        if aid and aid != "orchestra":
                            r_ok, r_err = self._restore_candidate_engine(aid)
                            if not r_ok:
                                self.add_log("err", f"Не удалось вернуть активную стратегию «{aid}»: {str(r_err)[:140]}")
                    elif self.winws.is_running() and not getattr(self.winws, "wf_excl_active", False):
                        # рабочий winws2 запущен без исключения тестовых портов — один раз перезапускаем
                        aid = self.state["status"].get("active_id")
                        if aid and aid != "orchestra":
                            r_ok, r_err = self._restore_candidate_engine(aid)
                            if not r_ok:
                                self.add_log("err", f"Не удалось перезапустить «{aid}» с изоляцией тестовых портов: {str(r_err)[:140]}")
            except Exception as e:  # noqa: BLE001
                self.add_log("warn", f"Подготовка изолированного автоподбора: {str(e)[:140]}")
            legacy_stopped = False
            try:
                if self.winws.is_running() and not getattr(self.winws, "wf_excl_active", False):
                    # winws2 не принял фильтр изоляции тестовых портов — на время подбора
                    # приостанавливаем рабочий движок (запасной вариант), в конце вернём активную стратегию
                    with self._engine_lock:
                        self.winws.kill_winws()
                    legacy_stopped = True
                    self.add_log("warn", "Изоляция тестовых портов недоступна — рабочий движок приостановлен на время подбора")
            except Exception:  # noqa: BLE001
                pass
            self._tune_legacy_stopped = legacy_stopped
            _kill_test_winws()
            _clean_tune_test_dir()
            try:
                if _ensure_tune_firewall_rules() and not getattr(self, "_fw_rule_logged", False):
                    self._fw_rule_logged = True
                    _pb = tune_port_base()
                    self.add_log("info", f"Брандмауэр: разрешены тестовые порты автоподбора "
                                         f"{_pb}–{_pb + TUNE_PORT_SPAN - 1} без запроса")
            except Exception:
                pass
        else:
            self._tune_legacy_stopped = False
        self._tuning_thread = threading.Thread(target=self._tuning_worker, args=(reason,), daemon=True)
        self._tuning_thread.start()
        return True, ""

    def stop_tuning(self):
        with self.lock:
            if not self.state["tuning"]["running"]:
                return False, "Подбор не запущен"
            self.state["tuning"]["cancelled"] = True
        self._cancel_tuning.set()
        self.add_log("warn", "Остановка подбора по запросу пользователя")
        return True, ""

    def _publish_results(self, results):
        with self.lock:
            self.state["tuning"]["results"] = copy.deepcopy(results)
            self.state["tuning"]["total"] = len(results)

    def _simulate_probes(self, cand):
        q = cand.get("sim_quality")
        if q is None:
            q = 0.5
            for k, v in SIM_QUALITY.items():
                if k in cand["id"]:
                    q = v
                    break
        rng = random.Random(hash(cand["id"]) & 0xFFFFFF)
        res = []
        for spec in FULL_PROBES:
            if spec["type"] == "stun":
                base_rtt = rng.uniform(22, 45) + (1 - q) * 900
                loss = 0.0 if q > 0.72 else (q > 0.55 and 0.34 or 0.67)
                replies = max(0, int(round(3 * (1 - loss))))
                if spec["id"] == "stun_sipnet":
                    base_rtt += rng.uniform(4, 16)
                r = {"id": spec["id"], "name": spec["name"], "type": "stun",
                     "category": "voice", "critical": spec["critical"], "weight": spec["weight"],
                     "host": spec["host"], "port": spec["port"],
                     "ok": replies >= 2, "rtt_ms": round(base_rtt, 1) if replies else None,
                     "loss": round(1 - replies / 3.0, 3), "replies": replies, "tries": 3,
                     "error": "" if replies >= 2 else "нет ответа STUN"}
                res.append(r)
            elif spec["type"] == "ws":
                okp = q if spec["category"] == "blocked" else min(1.0, q + 0.25)
                ok = rng.random() <= okp
                ttfb = round(rng.uniform(140, 480) + (1 - q) * rng.uniform(200, 900), 1)
                r = {"id": spec["id"], "name": spec["name"], "type": "ws",
                     "category": spec["category"], "critical": spec["critical"],
                     "weight": spec["weight"], "url": f"wss://{spec['host']}{spec.get('path', '/')}",
                     "host": spec["host"], "port": spec.get("port", 443),
                     "ok": ok, "status": 101 if ok else 0, "hello": ok,
                     "ttfb_ms": ttfb if ok else None, "tls_ms": round(rng.uniform(25, 90), 1) if ok else None,
                     "conn_ms": round(rng.uniform(20, 80), 1) if ok else None,
                     "total_ms": round(ttfb + 40, 1) if ok else 5000.0, "speed_kbps": None,
                     "error": "" if ok else "нет Hello (op 10) от WebSocket-шлюза (симуляция)"}
                res.append(r)
            elif spec["type"] == "ytvideo":
                okp = q if spec["category"] == "blocked" else min(1.0, q + 0.25)
                ok = rng.random() <= okp
                ttfb = round(rng.uniform(500, 1200) + (1 - q) * rng.uniform(500, 3000), 1)
                api_ms = round(rng.uniform(350, 900) + (1 - q) * rng.uniform(200, 1500), 1)
                r = {"id": spec["id"], "name": spec["name"], "type": "ytvideo",
                     "category": spec["category"], "critical": spec["critical"],
                     "weight": spec["weight"], "url": f"https://www.youtube.com/watch?v={spec.get('video_id', '')}",
                     "host": "googlevideo.com", "video_host": "rr1---sn-sim.googlevideo.com" if ok else "",
                     "port": 443, "api_ms": api_ms, "ok": ok, "status": 206 if ok else 0,
                     "ttfb_ms": ttfb if ok else None, "tls_ms": round(rng.uniform(40, 160), 1) if ok else None,
                     "conn_ms": round(rng.uniform(20, 80), 1) if ok else None,
                     "total_ms": ttfb + 80 if ok else 9000.0,
                     "speed_kbps": round(rng.uniform(60, 800), 1) if ok else None,
                     "video_bytes": 65536 if ok else 0,
                     "error": "" if ok else "видео не загрузилось: 0 из ≥32768 Б (симуляция)"}
                res.append(r)
            else:
                okp = q if spec["category"] == "blocked" else min(1.0, q + 0.25)
                ok = rng.random() <= okp
                ttfb = round(rng.uniform(120, 420) + (1 - q) * rng.uniform(200, 900), 1)
                r = {"id": spec["id"], "name": spec["name"], "type": "tcp",
                     "category": spec["category"], "critical": spec["critical"],
                     "weight": spec["weight"], "url": spec["url"], "host": urlsplit(spec["url"]).hostname,
                     "ok": ok, "status": 200 if ok else 0,
                     "ttfb_ms": ttfb if ok else None, "tls_ms": round(rng.uniform(25, 90), 1) if ok else None,
                     "conn_ms": round(rng.uniform(20, 80), 1) if ok else None,
                     "total_ms": ttfb if ok else 5000.0,
                     "speed_kbps": round(rng.uniform(40, 400), 1) if ok else None,
                     "error": "" if ok else "TimeoutError: simulated"}
                res.append(r)
        return res

    def _current_engine_score(self):
        """(id, эффективная оценка) стратегии, которая работает сейчас — база для сравнения в конце подбора.

        Сравниваем по rank, а не по score: у «сломанной» стратегии с критическим провалом
        rank = score − 18, поэтому стратегия без критических провалов оказывается лучше,
        даже если её score ниже.
        """
        with self.lock:
            mon = self.state["monitor"]
            active = self.state["status"].get("active_id")
            cur = None
            if mon.get("last_check"):
                lr = mon.get("last_result") or {}
                if lr.get("rank") is not None:
                    cur = float(lr["rank"])
                elif mon.get("score") is not None:
                    cur = float(mon["score"]) - 22.0 * float(lr.get("crit_fail") or 0)
            if cur is None:
                for r in self.state["tuning"]["results"]:
                    if r.get("id") == active and r.get("score") is not None:
                        cur = float(r["rank"] if r.get("rank") is not None else r["score"])
                        break
            if cur is None and mon.get("baseline"):
                cur = float(mon["baseline"])
            return active, cur

    def _restore_candidate_engine(self, cid):
        """Запустить рабочий winws2 с указанной стратегией, не меняя состояние (например, для изоляции портов)."""
        cand = self._cand(cid) if cid else None
        if not cand:
            return False, "кандидат не найден"
        if self.simulate:
            self.winws.start(Path(cand["preset"] or cand["name"]), cand["id"], cand,
                             overrides=self._active_overrides(cand) or None)
            return True, ""
        try:
            with self._engine_lock:
                self.winws.kill_winws()
                return self.winws.start(Path(cand["preset"]), cand["id"], cand,
                                        overrides=self._active_overrides(cand) or None)
        except Exception as e:  # noqa: BLE001
            return False, str(e)

    def _tune_retry_failed(self, probes, prober, rounds: int = 2):
        """Перепроверить только провалившиеся пробы (короткий всплеск сети), не всю серию."""
        if self.simulate:
            return probes
        specs = {p["id"]: p for p in FULL_PROBES}
        for rnd in range(max(0, int(rounds))):
            bad = [r for r in probes if not r.get("ok") and r.get("id") in specs]
            if not bad or self._cancel_tuning.is_set():
                break
            if self._cancel_tuning.wait(1.0 + 1.5 * rnd):
                break
            again = run_suite([specs[r["id"]] for r in bad], prober, retries=0)
            by_id = {r["id"]: r for r in again}
            for r in bad:
                r2 = by_id.get(r["id"])
                if r2 and r2.get("ok"):
                    r.clear()
                    r.update(r2)
        return probes

    def _tune_one_candidate(self, cand: dict, slot: dict, job: str):
        """Проверка одного кандидата в изолированном тестовом winws2 (выполняется в пуле потоков)."""
        if self.simulate:
            time.sleep(0.15 + 0.025 * len(FULL_PROBES))
            probes = self._simulate_probes(cand)
            return {"status": "done", "probes": probes, "score": score_results(probes)}
        preset = Path(cand["preset"])
        if not preset.is_file():
            return {"status": "invalid", "error": f"нет файла пресета: {preset}"}
        runner = _TestWinws(self.zapret_dir, slot["idx"])
        try:
            ok, err = runner.start(preset, cand, slot["lo"], slot["hi"], job=job)
            if not ok:
                return {"status": "invalid", "error": str(err)[:300]}
            prober = slot["prober"]
            probes = run_suite(FULL_PROBES, prober, timeout=5.0, retries=0)
            bad_n = sum(1 for r in probes if not r.get("ok"))
            crit_n = sum(1 for r in probes if (not r.get("ok")) and r.get("critical"))
            if bad_n and not self._cancel_tuning.is_set():
                # безнадёжных кандидатов не гоняем по кругу: им хватит одной быстрой перепроверки
                rounds = 2 if crit_n <= 4 else (1 if bad_n <= 15 else 0)
                if rounds:
                    probes = self._tune_retry_failed(probes, prober, rounds=rounds)
            return {"status": "done", "probes": probes, "score": score_results(probes)}
        except Exception as e:  # noqa: BLE001
            return {"status": "invalid", "error": str(e)[:300]}
        finally:
            runner.stop()

    def _log_tune_result(self, cand: dict, sc: dict, probes: list):
        slow_names = sorted([(float(r.get("ttfb_ms")), r.get("name") or r.get("id"))
                             for r in probes
                             if r.get("ok") and r.get("ttfb_ms") is not None
                             and r.get("type") in ("tcp", "ws", "rbxcontent")
                             and float(r.get("ttfb_ms")) > 1200.0], reverse=True)[:3]
        slow_txt = ("; медленно: " + ", ".join(f"{n} {t / 1000:.1f} с" for t, n in slow_names)) if slow_names else ""
        fail_names = [str(pr.get("name") or pr.get("id")) for pr in probes if not pr.get("ok")][:4]
        fail_txt = ("; не прошли: " + ", ".join(fail_names)) if fail_names else ""
        self.add_log("info",
                     f"«{cand['name']}»: оценка {sc['score']}, провалов {sc['crit_fail']} крит./{sc['normal_fail']} обычн., "
                     f"голос {sc['voice_rtt'] or '—'} мс{slow_txt}{fail_txt}")

    def _refresh_tuning_progress(self, cands, results, inflight):
        active_names = [cands[idx]["name"] for (idx, _slot) in inflight.values()]
        done_n = sum(1 for r in results if r["status"] == "done")
        with self.lock:
            t = self.state["tuning"]
            t["active_names"] = active_names
            t["done_count"] = done_n
            t["current_name"] = ", ".join(active_names)

    def _tuning_worker(self, reason):
        import concurrent.futures as _cf
        cands = list(self.candidates)
        results = [{
            "id": c["id"], "name": c["name"], "preset": str(Path(c["preset"]).name) if c["preset"] else c["name"],
            "source": c["source"], "status": "pending", "score": None, "rank": None,
            "metrics": {}, "probes": [], "error": "",
        } for c in cands]
        self._publish_results(results)
        best = None
        applied_id, applied_score = None, None
        engine_was_off = bool(self.state["status"].get("engine_off"))
        mode_after = self.state["settings"].get("engine_mode") or "winws2"
        inflight = {}
        guard_note = ""
        err_note = ""
        try:
            applied_id, applied_score = self._current_engine_score()
            queue = list(range(len(cands)))
            free_slots = []
            for k in range(TUNE_PORT_WORKERS):
                lo, hi = _tune_worker_range(k)
                free_slots.append({"idx": k, "lo": lo, "hi": hi, "prober": Prober((lo, hi))})
            pool = ThreadPoolExecutor(max_workers=TUNE_PORT_WORKERS, thread_name_prefix="zt-tune")
            try:
                while queue or inflight:
                    mode_after = self.state["settings"].get("engine_mode") or "winws2"
                    if self._cancel_tuning.is_set() or mode_after != "winws2":
                        break
                    need_submit = bool(queue and free_slots and len(inflight) < TUNE_PORT_WORKERS)
                    gname = self.game_guard_name() if need_submit else ""
                    vreason = ""
                    if need_submit and not gname:
                        vb, vr = self.voice_guard_active()
                        if vb:
                            vreason = vr or "звонок Discord"
                    guard = (f"запущен {gname}") if gname else vreason
                    if guard and not inflight:
                        # пауза: рабочий движок продолжает работать, новые проверки не запускаем
                        if guard_note != guard:
                            guard_note = guard
                            if gname:
                                self._game_deferred_log(gname, paused=True)
                            else:
                                self._voice_deferred_log(reason=vreason)
                        with self.lock:
                            self.state["tuning"]["current_name"] = f"пауза: {guard}"
                            self.state["tuning"]["active_names"] = []
                        while (not self._cancel_tuning.is_set()
                               and (self.state["settings"].get("engine_mode") or "winws2") == "winws2"
                               and (self.game_guard_name() or self.voice_guard_active()[0])):
                            self._cancel_tuning.wait(2.0)
                        with self.lock:
                            self.state["tuning"]["current_name"] = ""
                        continue
                    if not guard:
                        guard_note = ""
                    while (queue and free_slots and len(inflight) < TUNE_PORT_WORKERS and not guard
                           and not self._cancel_tuning.is_set()
                           and (self.state["settings"].get("engine_mode") or "winws2") == "winws2"):
                        idx = queue.pop(0)
                        slot = free_slots.pop(0)
                        cand = cands[idx]
                        with self.lock:
                            results[idx]["status"] = "running"
                            results[idx]["error"] = ""
                            self._publish_results(results)
                        fut = pool.submit(self._tune_one_candidate, cand, slot, str(idx))
                        inflight[fut] = (idx, slot)
                        self._refresh_tuning_progress(cands, results, inflight)
                    if not inflight:
                        if not queue:
                            break
                        self._cancel_tuning.wait(0.25)
                        continue
                    done, _ = _cf.wait(list(inflight.keys()), timeout=0.35, return_when=_cf.FIRST_COMPLETED)
                    for fut in done:
                        idx, slot = inflight.pop(fut)
                        free_slots.append(slot)
                        cand = cands[idx]
                        entry = results[idx]
                        try:
                            res = fut.result()
                        except Exception as e:  # noqa: BLE001
                            res = {"status": "invalid", "error": str(e)[:300]}
                        if res.get("status") == "done":
                            sc = res["score"]
                            probes = res["probes"]
                            entry.update({"status": "done", "score": sc["score"], "rank": sc["rank"],
                                          "metrics": sc, "probes": probes, "error": ""})
                            try:
                                self._log_tune_result(cand, sc, probes)
                            except Exception:
                                pass
                        else:
                            entry.update({"status": "invalid", "error": str(res.get("error") or "")[:300]})
                            self.add_log("err", f"Кандидат «{cand['name']}» не запустился: {entry['error'][:160]}")
                        with self.lock:
                            self._publish_results(results)
                        self._refresh_tuning_progress(cands, results, inflight)
                    if self._cancel_tuning.is_set() and inflight and not self.simulate:
                        _kill_test_winws()
            finally:
                if inflight:
                    for fut in list(inflight.keys()):
                        fut.cancel()
                    if not self.simulate:
                        _kill_test_winws()
                    _cf.wait(list(inflight.keys()), timeout=45)
                    for fut in list(inflight.keys()):
                        idx, slot = inflight.pop(fut)
                        if results[idx]["status"] == "running":
                            results[idx].update({"status": "pending", "error": ""})
                pool.shutdown(wait=True, cancel_futures=True)
            cancelled = self._cancel_tuning.is_set()
            mode_after = self.state["settings"].get("engine_mode") or "winws2"
            valid = [r for r in results if r["status"] == "done" and r.get("score") is not None]
            if valid and not cancelled and mode_after == "winws2":
                best = max(valid, key=lambda r: (r["rank"], r["score"]))
        except Exception as e:  # noqa: BLE001
            err_note = f"{type(e).__name__}: {e}"
        finally:
            cancelled = self._cancel_tuning.is_set()
            if err_note:
                try:
                    self.add_log("err", f"Ошибка автоподбора: {err_note[:160]}")
                except Exception:
                    pass
            if not self.simulate:
                _kill_test_winws()
                _clean_tune_test_dir()
            with self.lock:
                self.state["tuning"]["running"] = False
                self.state["tuning"]["finished_at"] = time.time()
                self.state["tuning"]["cancelled"] = cancelled
                self.state["tuning"]["pause_until"] = 0.0
                self.state["tuning"]["active_names"] = []
                self.state["tuning"]["done_count"] = sum(1 for r in results if r["status"] == "done")
                self.state["tuning"]["results"] = copy.deepcopy(results)
                self.state["tuning"]["best_id"] = best["id"] if best else None
                if self.state["status"].get("active_id") != "orchestra":
                    if self.state["status"].get("engine_off"):
                        self.state["status"]["mode"] = "stopped"
                    else:
                        self.state["status"]["mode"] = ("monitoring" if self.state["settings"].get("monitor_enabled")
                                                        else "idle")
            if cancelled:
                self.add_log("warn", "Подбор отменён — рабочая стратегия не менялась")
                if getattr(self, "_tune_legacy_stopped", False):
                    aid = self.state["status"].get("active_id")
                    if aid and aid != "orchestra" and not engine_was_off:
                        r_ok, r_err = self._restore_candidate_engine(aid)
                        if not r_ok:
                            self.add_log("err", f"Не удалось вернуть активную стратегию: {str(r_err)[:140]}")
            elif mode_after == "orchestrator":
                if self.state["status"].get("active_id") != "orchestra":
                    self.add_log("info", "Подбор прерван переключением движка — запускаю оркестратор")
                    self._apply_official_orchestra(reason="tune")
            elif best:
                keep_id, keep_score = applied_id, applied_score
                best_rank = float(best.get("rank") if best.get("rank") is not None else -1e9)
                keep_better = bool(keep_id) and keep_id != "orchestra" and (best["id"] == keep_id or (
                    keep_score is not None and best_rank <= float(keep_score)))
                ac = self._cand(keep_id) if keep_id else None
                if keep_better:
                    if best["id"] != keep_id:
                        self.add_log("ok", f"Лучший из проверенных «{best['name']}» (оценка {best['score']}) не лучше "
                                           f"работающей «{ac['name'] if ac else keep_id}» — оставляю её")
                    else:
                        self.add_log("ok", f"Лучшая стратегия: «{best['name']}» (оценка {best['score']}) — уже работает")
                    if self.state["status"].get("active_id") != keep_id:
                        ok, err = self.apply_candidate(keep_id, reason="tune", baseline=keep_score)
                        if not ok:
                            self.add_log("err", f"Не удалось вернуть «{ac['name'] if ac else keep_id}»: {err}")
                    elif (not engine_was_off and not self.simulate and not self.winws.is_running()):
                        self._restore_candidate_engine(keep_id)
                else:
                    self.add_log("ok", f"Лучшая стратегия: «{best['name']}» (оценка {best['score']}) — применяю")
                    ok, err = self.apply_candidate(best["id"], reason="tune", baseline=best["score"])
                    if not ok:
                        self.add_log("err", f"Не удалось применить лучшую стратегию: {err}")
            elif not self.state["status"].get("active_id") and mode_after == "winws2":
                self.add_log("err", "Ни одна стратегия не прошла тестирование")
            try:
                if self.analytics is not None:
                    top = sorted([r for r in results if r.get("status") == "done" and r.get("score") is not None],
                                 key=lambda r: (r.get("rank") if r.get("rank") is not None else -1e9), reverse=True)[:5]
                    tst = self.state["tuning"]
                    self.analytics.track("tuning_finished", reason=reason, cancelled=bool(cancelled),
                                         total=len(cands),
                                         tested=sum(1 for r in results if r.get("status") == "done"),
                                         invalid=sum(1 for r in results if r.get("status") == "invalid"),
                                         best_id=(best or {}).get("id") or "", best_score=(best or {}).get("score"),
                                         applied_id=self.state["status"].get("active_id") or "",
                                         burst_requeues=0,
                                         duration_s=round(float(tst.get("finished_at") or 0) - float(tst.get("started_at") or 0), 1),
                                         top=[{"id": r.get("id"), "score": r.get("score"), "rank": r.get("rank")} for r in top])
            except Exception:
                pass
            self._persist()

    # ---------- orchestrator (собственный движок ZapTune) ----------
    def _orch_journal(self, ev: str, **kw):
        entry = {"t": time.time(), "ev": ev}
        entry.update(kw)
        orch = self.state["orchestrator"]
        orch["journal"].append(entry)
        if len(orch["journal"]) > 150:
            del orch["journal"][:len(orch["journal"]) - 150]

    def _orch_build_pool(self, active_id=None, limit=5):
        """Пул стратегий: активная, затем лучшие по результатам подбора, затем по порядку кандидатов."""
        with self.lock:
            done = [r for r in self.state["tuning"]["results"]
                    if r.get("status") == "done" and r.get("score") is not None]
            done.sort(key=lambda r: (-(r.get("rank") if r.get("rank") is not None else -999.0), -float(r.get("score") or 0)))
            pool, seen = [], set()

            def push(cid, score, source):
                if cid and cid not in seen and self._cand(cid):
                    seen.add(cid)
                    pool.append({"id": cid, "score": float(score) if score is not None else None, "source": source})

            if active_id:
                sc = next((r.get("score") for r in done if r["id"] == active_id), None)
                push(active_id, sc, "active")
            for r in done:
                push(r["id"], r.get("score"), "tuning")
            for c in self.candidates:
                push(c["id"], None, "order")
            pool = pool[:max(2, int(limit))]
            orch = self.state["orchestrator"]
            orch["pool"] = pool
            orch["pos"] = 0
            return pool

    def _orch_on_apply(self, cid, reason, baseline=None):
        """Вызывается из apply_candidate: обновляет состояние оркестратора."""
        orch = self.state["orchestrator"]
        mode = self.state["settings"].get("engine_mode") or "winws2"
        orch["mode"] = mode
        orch["candidate"] = cid or ""
        if mode != "orchestrator":
            orch["active"] = False
            return
        orch["active"] = True
        if cid == "orchestra":
            # официальный оркестратор: пул пресетов не используется
            orch["locked"] = False
            return
        cand = self._cand(cid) if cid else None
        pool_ids = [p["id"] for p in orch.get("pool") or []]
        keep = reason == "orchestrator" and cid in pool_ids
        if not keep:
            self._orch_build_pool(active_id=cid)
            self._orch_journal("pool", items=[p["id"] for p in orch["pool"]], active=cid, reason=reason)
        else:
            orch["pos"] = pool_ids.index(cid)
        orch["locked"] = False
        if reason != "orchestrator":  # при переключении событие "switch" пишет _orch_try_switch
            self._orch_journal("active", id=cid, name=cand["name"] if cand else cid, reason=reason, score=baseline)

    def _orch_try_switch(self, bad_reasons) -> bool:
        """Переключение на следующую стратегию из пула. False — пул исчерпан."""
        with self.lock:
            orch = self.state["orchestrator"]
            cur = self.state["status"]["active_id"]
            pool = orch.get("pool") or []
            if not pool or all(p["id"] != cur for p in pool):
                pool = self._orch_build_pool(active_id=cur)
            ids = [p["id"] for p in pool]
            start_idx = (ids.index(cur) + 1) if cur in ids else 0
            reason = "; ".join(bad_reasons)[:160]
            for i in range(start_idx, len(pool)):
                p = pool[i]
                if p["id"] == cur:
                    continue
                cand = self._cand(p["id"])
                if not cand:
                    continue
                ok, err = self.apply_candidate(p["id"], reason="orchestrator", baseline=p.get("score"))
                if ok:
                    with self.lock:
                        orch["pos"] = i
                        orch["switches"] += 1
                        self._orch_journal("switch", frm=cur, to=p["id"], to_name=cand["name"],
                                           reason=reason, score=p.get("score"), pos=i)
                    self.add_log("ok", f"Оркестратор: переключаюсь на запасную стратегию «{cand['name']}» ({i + 1}/{len(pool)})")
                    return True
                self.add_log("err", f"Оркестратор: не удалось применить «{cand['name']}»: {err[:140]}")
            return False

    def _stop_tuning_and_wait(self, timeout: float = 30.0):
        """Остановить идущий подбор пресетов winws2 и дождаться завершения его потока.

        Подбор перезапускает winws2 на каждом кандидате, поэтому переключение движка при идущем
        подборе без его остановки ломало бы работу (особенно официальному оркестратору).
        """
        th = self._tuning_thread
        if not self.state["tuning"]["running"] and not (th is not None and th.is_alive()):
            return
        with self.lock:
            was_running = bool(self.state["tuning"]["running"])
        if was_running:
            self.add_log("warn", "Переключение движка: сначала останавливаю идущий подбор пресетов winws2")
        self._cancel_tuning.set()
        if th is not None and th is not threading.current_thread() and th.is_alive():
            th.join(timeout=timeout)
        # подбор для хоста тоже перебирает пресеты и перезапускает winws2
        try:
            if getattr(self, "_host_running", False):
                self._host_cancel.set()
                ht = getattr(self, "_host_thread", None)
                if ht is not None and ht is not threading.current_thread():
                    ht.join(timeout=10.0)
        except Exception:
            pass

    def set_engine_mode(self, mode: str):
        if mode not in ("winws2", "orchestrator"):
            return False, "Неизвестный движок"
        # при идущем подборе пресетов winws2 сначала штатно останавливаем его и ждём завершения
        self._stop_tuning_and_wait()
        apply_after = None
        with self.lock:
            old = self.state["settings"].get("engine_mode")
            self.state["settings"]["engine_mode"] = mode
            orch = self.state["orchestrator"]
            orch["mode"] = mode
            active = self.state["status"].get("active_id")
            if mode == "orchestrator":
                orch["active"] = True
                orch["locked"] = False
                self._orch_journal("enable", official=True)
                self.add_log("ok", "Движок: выбран оркестратор")
                self.state["status"]["active_id"] = "orchestra"
                if old != "orchestrator" and self.allow_control and (
                        self.state["settings"].get("auto_apply_on_start", True) or active):
                    apply_after = "orchestra"
            else:
                orch["active"] = False
                self._orch_journal("disable")
                self.add_log("info", "Движок: winws2 (классический режим)")
                if active == "orchestra":
                    best = self._best_tuned_candidate() or self._default_start_candidate()
                    self.state["status"]["active_id"] = best
                    if old == "orchestrator" and self.allow_control and best:
                        apply_after = best
            if old != mode and self.state["settings"].get("monitor_enabled"):
                self.state["monitor"]["next_check"] = time.time() + 1.5
        self._persist()
        if apply_after:
            if apply_after == "orchestra":
                self._apply_official_orchestra(reason="mode")
            else:
                self.apply_candidate(apply_after, reason="mode")
        return True, ""

    def check_updates(self):
        try:
            import updater
            res = updater.check_updates(APP_VERSION)
        except Exception as e:  # noqa: BLE001
            res = {"ok": False, "current": APP_VERSION, "latest": "", "available": False, "url": "",
                   "message": f"Ошибка проверки обновлений: {e}"}
        self.last_update = res
        self.add_log("info", "Обновления: " + str(res.get("message") or ""))
        return res

    # ---------- официальный оркестратор Zapret (orchestra runtime) ----------
    def _active_vpn_udp_ports(self) -> list:
        try:
            return self.warp.vpn_udp_ports()
        except Exception:
            return []

    def on_vpn_changed(self, reason: str = "vpn"):
        """VPN включили/выключили или сменили профиль — перезапустить активный движок,
        чтобы фильтры WinDivert исключили (или вернули) UDP-порт endpoint'а туннеля."""
        with self.lock:
            if self.simulate or not self.allow_control:
                return False, ""
            if self.state["tuning"]["running"] or getattr(self, "_host_running", False):
                return False, ""
            if self.state["status"].get("engine_off"):
                return False, ""
            active = self.state["status"].get("active_id")
            if not active:
                return False, ""
            mode = self.state["settings"].get("engine_mode") or "winws2"
        if active == "orchestra" or mode == "orchestrator":
            return self._apply_official_orchestra(reason=reason)
        if self._cand(active):
            return self.apply_candidate(active, reason=reason)
        return False, ""

    def _orchestra_events_snapshot(self, limit: int = 40) -> dict:
        """Последние события официального оркестратора Zapret (data\\orchestra\\events.jsonl) для журнала в UI.

        Оркестратор пишет туда каждое решение по ЛЮБОМУ соединению (не только из списка проверок):
        choose (какая стратегия выбрана), success/fail (чем закончилось), lock (стратегия закреплена
        за сайтом), tunnel, resumed и т.д.
        """
        path = DATA_DIR / "orchestra" / "events.jsonl"
        res = {"events": [], "total": 0, "success": 0, "fail": 0, "lock": 0, "hosts": 0, "apps": 0,
               "strategies": 0, "path": str(path), "size": 0, "updated": None}
        try:
            if not path.is_file():
                return res
            size = path.stat().st_size
            res["size"] = size
            res["updated"] = path.stat().st_mtime
            with open(path, "rb") as f:
                f.seek(max(0, size - 262144))
                raw = f.read().decode("utf-8", "replace")
            all_ev = []
            for ln in raw.splitlines():
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    e = json.loads(ln)
                except Exception:
                    continue  # первая строка может быть обрезана
                if isinstance(e, dict):
                    all_ev.append(e)
            res["total"] = len(all_ev)
            hosts, apps, strats = set(), set(), set()
            for e in all_ev:
                ev = str(e.get("ev") or "")
                if ev == "success":
                    res["success"] += 1
                elif ev == "fail":
                    res["fail"] += 1
                elif ev == "lock":
                    res["lock"] += 1
                if e.get("host"):
                    hosts.add(str(e["host"]))
                if e.get("app"):
                    apps.add(str(e["app"]))
                if e.get("strategy"):
                    strats.add(str(e["strategy"]))
            res["hosts"], res["apps"], res["strategies"] = len(hosts), len(apps), len(strats)
            keep = ("t", "ev", "pool", "host", "strategy", "ok", "fail", "n", "why", "app", "ip", "port",
                    "ttfb", "dur", "in", "out", "sni", "name", "sec", "guess", "whole", "wait")
            for e in all_ev[-limit:]:
                res["events"].append({k: e.get(k) for k in keep if k in e})
        except Exception:
            pass
        return res

    def _orchestra_template_dir(self):
        try:
            return orchestra.template_dir(APP_DIR, RESOURCE_DIR)
        except Exception:
            return None

    def _best_tuned_candidate(self):
        with self.lock:
            done = [r for r in self.state["tuning"]["results"]
                    if r.get("status") == "done" and r.get("score") is not None and self._cand(r["id"])]
        if not done:
            return None
        done.sort(key=lambda r: (-(r.get("rank") if r.get("rank") is not None else -999.0),
                                 -float(r.get("score") or 0)))
        return done[0]["id"]

    def _orchestra_forget_failed_hosts(self, probes=None) -> list:
        """Перед перезапуском оркестратора сбросить закрепление стратегий для хостов, чьи проверки
        сейчас провалились: убрать host_lock, добавить неудачную стратегию в user_block (чтобы
        оркестратор не выбрал её снова для этого хоста) и очистить host_stat хоста для переобучения.
        Иначе закреплённая стратегия (например, discord.com → fake_md5sig_fake_tls с обрезанной
        загрузкой сайта) навсегда остаётся «рабочей», несмотря на реальный провал проверки."""
        db = DATA_DIR / "orchestra" / "orchestra.sqlite"
        if not db.is_file():
            return []
        # проба -> (хост, пулы оркестратора, которые она проверяет): H3-пробы не должны сбрасывать
        # TLS-закрепление Roblox (pass для rbxcdn.com), а TCP-пробы не трогают QUIC-базу
        host_pools: dict = {}
        for p in (probes if probes is not None else (self.state["monitor"].get("probes") or [])):
            if p.get("ok"):
                continue
            h = str(p.get("host") or "").strip().lower().rstrip(".")
            if not h:
                u = str(p.get("url") or "")
                if u:
                    try:
                        h = (urlsplit(u).hostname or "").lower().rstrip(".")
                    except Exception:
                        h = ""
            if not h:
                continue
            typ = str(p.get("type") or "").lower()
            if typ in ("h3", "h3site"):
                pools = {"quic"}
            elif typ == "stun":
                pools = {"stun", "discord", "unknown"}
            else:
                pools = {"tls", "http", "tcp_other"}
            host_pools.setdefault(h, set()).update(pools)
        if not host_pools:
            return []

        def matches(db_host: str, pool: str) -> bool:
            h = str(db_host or "").strip().lower().rstrip(".")
            if not h:
                return False
            return any(pool in pools and (fh == h or fh.endswith("." + h))
                       for fh, pools in host_pools.items())

        changed = []
        try:
            import sqlite3
            con = sqlite3.connect(str(db), timeout=5.0)
            try:
                cur = con.cursor()
                for pool, host, sid in cur.execute("SELECT pool, host, id FROM host_lock").fetchall():
                    if not matches(host, pool):
                        continue
                    cur.execute("DELETE FROM host_lock WHERE pool=? AND host=?", (pool, host))
                    cur.execute("INSERT OR IGNORE INTO user_block(pool, host, id) VALUES(?,?,?)",
                                (pool, host, sid))
                    cur.execute("DELETE FROM host_stat WHERE pool=? AND host=?", (pool, host))
                    changed.append(f"{host} [{pool}] {sid}")
                for pool, host in cur.execute("SELECT DISTINCT pool, host FROM host_stat").fetchall():
                    if matches(host, pool):
                        cur.execute("DELETE FROM host_stat WHERE pool=? AND host=?", (pool, host))
                        entry = f"{host} [{pool}]"
                        if not any(c.startswith(entry + " ") for c in changed):
                            changed.append(entry)
                con.commit()
            finally:
                con.close()
        except Exception as e:  # noqa: BLE001
            self.add_log("warn", f"Оркестратор: не удалось сбросить закрепление хостов: {e}")
        return changed

    def _apply_official_orchestra(self, reason: str = "manual", baseline=None):
        """Запустить официальный оркестратор Zapret (winws2 @data/orchestra/orchestra.runtime.txt)."""
        tdir = self._orchestra_template_dir()
        if tdir is None:
            return False, "не найден шаблон оркестратора (runtime/orchestra)"
        work = DATA_DIR / "orchestra"
        try:
            ports = self._active_vpn_udp_ports()
            cfg, err = orchestra.generate(tdir, work, self.zapret_dir, exclude_udp_ports=ports)
            if cfg is None:
                return False, err or "ошибка генерации orchestra runtime"
        except Exception as e:  # noqa: BLE001
            return False, f"ошибка сборки orchestra runtime: {e}"
        forgot = []
        if not self.simulate:
            with self._engine_lock:
                if self.winws.official_gui_running():
                    self.winws.kill_official()
                    self.add_log("warn", "Zapret GUI закрыт, чтобы не конфликтовать за winws2")
                if reason == "auto":
                    # останавливаем старый winws2, чтобы безопасно поправить базу обучения оркестратора
                    try:
                        self.winws.kill_winws()
                    except Exception:
                        pass
                    forgot = self._orchestra_forget_failed_hosts()
                ok, err = self.winws.start_orchestra(cfg)
            if not ok:
                self.add_log("err", f"Не удалось запустить оркестратор: {err[:200]}")
                return False, err
            threading.Thread(target=self._maybe_start_tgproxy, args=("auto",), daemon=True).start()
        else:
            self.winws.start_orchestra(cfg)
        if forgot:
            self.add_log("warn", "Оркестратор: сброшено закрепление для переобучения — "
                                 + ", ".join(forgot[:5]) + ("…" if len(forgot) > 5 else ""))
            try:
                self._orch_journal("forget", hosts=forgot[:8])
            except Exception:
                pass
        if baseline is None:
            best = self._best_tuned_candidate()
            if best:
                with self.lock:
                    for r in self.state["tuning"]["results"]:
                        if r.get("id") == best and r.get("score") is not None:
                            baseline = r["score"]
                            break
        with self.lock:
            # для оркестратора «принятые» провалы не скрывают реальные сбои: критичные проверки
            # (Discord, Roblox, YouTube и т.д.) всегда считаются деградацией и ведут к переобучению
            accepted = []
            self.state["status"]["active_id"] = "orchestra"
            self.state["status"]["engine_off"] = False
            self.state["status"]["mode"] = "monitoring" if self.state["settings"]["monitor_enabled"] else "idle"
            self.state["monitor"]["accepted_fail_ids"] = accepted
            self.state["monitor"]["consecutive_bad"] = 0
            self.state["monitor"]["degraded_reason"] = ""
            self.state["monitor"]["last_check"] = None
            self.state["monitor"]["last_result"] = {}
            self.state["monitor"]["probes"] = []
            self.state["monitor"]["next_check"] = time.time() + (2.0 if baseline is not None else 0.5)
            if baseline is not None:
                self.state["monitor"]["baseline"] = float(baseline)
                self.state["monitor"]["score"] = float(baseline)
                self.state["monitor"]["health"] = float(baseline)
            orch = self.state["orchestrator"]
            orch["active"] = True
            orch["mode"] = "orchestrator"
            orch["candidate"] = "orchestra"
            orch["locked"] = False
            orch["config"] = str(cfg)
            self._orch_journal("orch_start", reason=reason, vpn_ports=ports)
        suffix = {"manual": " (вручную)", "tune": " (автоподбор)", "auto": " (авто)",
                  "startup": " (при запуске)", "mode": " (смена движка)",
                  "vpn": " (обновление фильтров VPN)"}.get(reason, "")
        self.add_log("ok", f"Активная стратегия: «Оркестратор»{suffix}")
        if ports:
            self.add_log("info", f"Оркестратор: UDP-порт(ы) VPN {', '.join(str(p) for p in ports)} исключены из перехвата winws2")
        try:
            if self.analytics is not None:
                self.analytics.track("strategy_applied", id="orchestra", reason=reason, engine_mode="orchestrator",
                                     score=baseline)
        except Exception:
            pass
        self._persist()
        return True, ""

    # ---------- самообновление ----------
    def _set_update_progress(self, **kw):
        with self.lock:
            self.update_progress.update(kw)

    def start_self_update(self):
        """Скачать установщик последнего релиза, установить его поверх текущей папки и перезапуститься."""
        with self.lock:
            upd = self.last_update
            if not upd or not upd.get("available") or not upd.get("latest"):
                return False, "Обновлений нет — сначала нажмите «Проверить обновления»"
            if self.update_progress.get("running"):
                return False, "Обновление уже выполняется"
            if not (self.simulate or (FROZEN and os.name == "nt")):
                return False, "Самообновление доступно только в установленной версии ZapTune.exe"
            if self.state["tuning"]["running"]:
                return False, "Идёт автоподбор — дождитесь завершения или остановите его"
            if getattr(self, "_host_running", False):
                return False, "Идёт подбор для хоста — дождитесь завершения"
            tag = str(upd.get("latest"))
            repo = str(upd.get("repo") or "")
            self.update_progress = {"running": True, "stage": f"Подготовка обновления {tag}…", "percent": 0,
                                    "downloaded": 0, "total": 0, "message": "", "error": "", "version": tag}
        self.add_log("info", f"Обновление: начинаю загрузку версии {tag}…")
        try:
            if self.analytics is not None:
                self.analytics.track("update_started", to=tag, **{"from": APP_VERSION})
        except Exception:
            pass
        threading.Thread(target=self._update_worker, args=(repo, tag), daemon=True,
                         name="zaptune-update").start()
        return True, ""

    def _start_update_watchdog(self, installer_pid: int):
        """Detached-сторож самообновления: ждёт завершения установщика и, если ZapTune не был
        запущен сам, стартует C:\\ZapTune\\ZapTune.exe. Пишет шаги в data\\update_install.log."""
        import tempfile as _tf
        # каталог %TEMP%\opencode может отсутствовать — пишем скрипт в data
        ps = DATA_DIR / "update_relaunch.ps1"
        log = DATA_DIR / "update_install.log"
        script = r"""param([int]$InstallerPid, [string]$Target, [string]$Log)
$ErrorActionPreference = 'SilentlyContinue'
function Say([string]$m) { try { Add-Content -Path $Log -Value ("[" + (Get-Date -Format 'HH:mm:ss') + "] watchdog: " + $m) -Encoding UTF8 } catch {} }
try { $p = Get-Process -Id $InstallerPid; if ($p) { [void]$p.WaitForExit(300000) } } catch {}
Say "installer exited (pid=$InstallerPid)"
function Get-ZT { Get-Process -Name ZapTune -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.ToLower().StartsWith($Target.ToLower()) } }
function Ping-ZT { try { $r = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8787/api/ping' -TimeoutSec 2; if ($r.Content -match 'ZapTune') { return $true } } catch {}; return $false }
$exe = Join-Path $Target 'ZapTune.exe'
$deadline = (Get-Date).AddMinutes(10)
$nextLaunch = (Get-Date).AddSeconds(6)
$launches = 0
while ((Get-Date) -lt $deadline) {
  if (Ping-ZT) { Say "ZapTune is up (ping ok)"; exit 0 }
  if (Get-ZT) { Start-Sleep -Seconds 3; continue }
  if (((Get-Date) -ge $nextLaunch) -and ($launches -lt 6)) {
    $launches += 1
    if (Test-Path $exe) {
      try { Start-Process -FilePath $exe -WorkingDirectory $Target | Out-Null; Say ("launch attempt " + $launches) } catch { Say ("start failed: " + $_.Exception.Message) }
    }
    $nextLaunch = (Get-Date).AddSeconds(45)
  }
  Start-Sleep -Seconds 3
}
Say "watchdog timeout: ZapTune did not respond to ping"
"""
        ps.write_text(script, encoding="utf-8")
        subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
                          "-ExecutionPolicy", "Bypass", "-File", str(ps),
                          "-InstallerPid", str(int(installer_pid)), "-Target", str(APP_DIR), "-Log", str(log)],
                         creationflags=0x08000000, close_fds=True, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _update_worker(self, repo: str, tag: str):
        import tempfile as _tf
        try:
            import updater as _upd
            repo = repo or _upd.GITHUB_REPO
            if self.simulate:
                total = 80_000_000
                for pct in range(0, 101, 5):
                    time.sleep(0.12)
                    self._set_update_progress(percent=pct, downloaded=int(total * pct / 100), total=total,
                                              stage=f"Скачивание обновления {tag}… {pct}%")
                self._set_update_progress(stage="Установка и перезапуск…", percent=100)
                time.sleep(0.6)
                msg = (f"Обновление {tag} установлено (симуляция) — в реальной версии ZapTune "
                       f"закрылся бы и открылся уже новой версией")
                self._set_update_progress(running=False, stage="done", message=msg)
                self.add_log("ok", msg)
                return
            dest = Path(_tf.gettempdir()) / f"ZapTuneSetup_update_{tag.lstrip('v')}.exe"
            # чистим установщики прошлых обновлений (каждый ~85 МБ)
            try:
                for old in Path(_tf.gettempdir()).glob("ZapTuneSetup_update_*.exe"):
                    if old.name != dest.name:
                        try:
                            old.unlink()
                        except Exception:
                            pass
            except Exception:
                pass
            try:
                if dest.exists():
                    dest.unlink()
            except Exception:
                pass

            def cb(done, total):
                pct = int(done * 100 / total) if total else 0
                self._set_update_progress(downloaded=done, total=total, percent=pct,
                                          stage=f"Скачивание обновления {tag}… {pct}%")

            self._set_update_progress(stage=f"Скачивание обновления {tag}…")
            ok, err = _upd.download_installer(repo, dest, progress_cb=cb, tag=tag)
            if not ok:
                self._set_update_progress(running=False, error=str(err), stage="error")
                self.add_log("err", "Обновление: " + str(err))
                return
            try:
                size_mb = dest.stat().st_size / 1048576.0
            except Exception:
                size_mb = 0
            args = [str(dest), "--silent", "--target", str(APP_DIR),
                    "--log", str(DATA_DIR / "update_install.log")]
            try:
                if not bool(self.autostart.status(force=True).get("exists")):
                    args.append("--no-autostart")
            except Exception:
                pass
            # флаг для нового экземпляра: идёт самообновление (старый процесс может ещё держать порт)
            try:
                DATA_DIR.mkdir(parents=True, exist_ok=True)
                (DATA_DIR / "update_pending.flag").write_text(str(time.time()), encoding="utf-8")
            except Exception:
                pass
            self._set_update_progress(stage="Остановка ZapTune и установка обновления…", percent=100)
            self.add_log("info", f"Обновление: установщик {tag} скачан ({size_mb:.0f} МБ), "
                                 f"останавливаю ZapTune и запускаю установку (winws2/прокси/DNS будут остановлены)")
            self._persist()
            # Сначала штатно останавливаем движок (winws2, Telegram-прокси, WARP, DoH-DNS с восстановлением
            # прежних DNS), чтобы установщик не прервал это завершение принудительно.
            try:
                self.shutdown()
            except Exception:
                pass
            time.sleep(0.5)
            flags = 0x08000000 if os.name == "nt" else 0
            proc = subprocess.Popen(args, cwd=str(dest.parent), creationflags=flags)
            # сторож перезапуска: если установщик завершился, а ZapTune так и не поднялся — запускаем его сами
            try:
                self._start_update_watchdog(proc.pid)
            except Exception:
                pass
            try:
                rc = proc.wait(timeout=240)
            except Exception:
                rc = None
            # Сюда попадаем, только если приложение всё ещё живо (установщик сам вызывает /api/shutdown).
            if rc is not None and rc != 0:
                msg = (f"Установщик завершился с кодом {rc}. Скачайте обновление вручную на странице релиза "
                       f"или перезапустите ZapTune и повторите.")
                self._set_update_progress(running=False, stage="error", error=msg)
                self.add_log("err", "Обновление: " + msg)
            else:
                self._set_update_progress(running=False, stage="done",
                                          message="Установщик завершил работу — перезапустите ZapTune вручную")
        except Exception as e:  # noqa: BLE001
            self._set_update_progress(running=False, stage="error", error=f"Ошибка обновления: {e}")
            self.add_log("err", f"Обновление: ошибка: {e}")

    # ---------- защита активных звонков (Discord) и ручной пуск/стоп движка ----------
    def voice_guard_active(self):
        """(активен ли звонок, причина). При включённой защите авто-перезапуски движка откладываются."""
        with self.lock:
            enabled = bool(self.state["settings"].get("voice_guard", True))
        if not enabled:
            return False, ""
        if self.simulate:
            if self.state["settings"].get("_sim_voice_call"):
                return True, "звонок Discord (симуляция)"
            return False, ""
        active, info = detect_voice_call()
        if not active:
            return False, ""
        return True, ("звонок Discord" + (f" ({info})" if info else ""))

    def _voice_deferred_log(self, reason: str = ""):
        now = time.time()
        with self.lock:
            last = float(self.state["monitor"].get("voice_defer_log_at") or 0)
            if now - last < 60.0:
                return
            self.state["monitor"]["voice_defer_log_at"] = now
        self.add_log("info", f"Обнаружен {reason or 'звонок Discord'} — автоматический перезапуск движка "
                             f"отложен до конца звонка (ручные действия доступны)")

    def game_guard_name(self) -> str:
        """Запущена ли игра, для которой перезапуск winws2 рвёт загрузку ресурсов (Roblox Player)."""
        if self.simulate:
            return "Roblox (симуляция)" if self.state["settings"].get("_sim_game") else ""
        return detect_running_game()

    def _game_deferred_log(self, name: str = "Roblox", paused: bool = False):
        now = time.time()
        with self.lock:
            last = float(self.state["monitor"].get("game_defer_log_at") or 0)
            if now - last < 60.0:
                return
            self.state["monitor"]["game_defer_log_at"] = now
        if paused:
            self.add_log("info", f"Запущен {name} — подбор приостановлен, чтобы не перезапускать winws2 и не рвать "
                                 f"загрузку скинов/GUI/ассетов игры; активная стратегия продолжает работать")
        else:
            self.add_log("info", f"Запущен {name} — автоподбор отложен, чтобы не перезапускать winws2 во время игры")

    def start_engine(self):
        """Кнопка «Запустить движок»: применить активную (или v3_hybrid) стратегию и включить winws2."""
        with self.lock:
            if not self.allow_control:
                return False, "Нужны права администратора"
            if self.state["tuning"]["running"]:
                return False, "Идёт автоподбор — дождитесь завершения"
            if self._host_running:
                return False, "Идёт подбор для хоста — дождитесь завершения"
            if self.state["settings"].get("engine_mode") == "orchestrator":
                cid = "orchestra"
                cand = None
            else:
                cid = self.state["status"].get("active_id")
                if not cid or not self._cand(cid):
                    cid = self._default_start_candidate()
                cand = self._cand(cid) if cid else None
        if cid != "orchestra" and not cand:
            return False, "Нет доступной стратегии для запуска"
        ok, err = self.apply_candidate(cid, reason="manual")
        if ok:
            self.add_log("ok", f"Движок запущен: «{'Оркестратор' if cid == 'orchestra' else cand['name']}»")
        return ok, err

    def stop_engine(self):
        """Кнопка «Остановить движок»: остановить winws2 и поставить фоновые перепроверки на паузу."""
        with self.lock:
            if not self.allow_control:
                return False, "Нужны права администратора"
            if self.state["tuning"]["running"]:
                return False, "Идёт автоподбор — сначала остановите подбор"
            if self._host_running:
                return False, "Идёт подбор для хоста — дождитесь завершения"
        with self._engine_lock:
            with self.lock:
                self.state["status"]["engine_off"] = True
                self.state["status"]["mode"] = "stopped"
                self.state["monitor"]["next_check"] = time.time() + 10 ** 8
            try:
                self.winws.stop_ours()
            except Exception:
                pass
        self._orch_journal("engine_stop")
        self.add_log("warn", "Движок остановлен вручную: winws2 остановлен, фоновый мониторинг на паузе")
        self._persist()
        return True, ""

    # ---------- per-host оркестратор ----------
    def _load_orch_hosts(self):
        try:
            if self._orch_hosts_path.is_file():
                data = json.loads(self._orch_hosts_path.read_text(encoding="utf-8"))
                hosts = data.get("hosts") if isinstance(data, dict) else None
                if isinstance(hosts, dict):
                    self.orch_hosts = {k: v for k, v in hosts.items() if isinstance(v, dict) and v.get("host")}
        except Exception:
            self.orch_hosts = {}

    def _save_orch_hosts(self):
        try:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            tmp = self._orch_hosts_path.with_suffix(".tmp")
            with self.lock:
                data = {"version": 1, "updated": time.time(), "hosts": copy.deepcopy(self.orch_hosts)}
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(tmp, self._orch_hosts_path)
        except Exception:
            pass

    def _orch_family(self, cand) -> str:
        if cand and cand.get("kind") == "flowseal2":
            return "flowseal2"
        return "official"

    def _orch_base_cand(self):
        cid = self.state["status"].get("active_id")
        return self._cand(cid) if cid else None

    def _cand_args(self, cand) -> list:
        if cand.get("kind") == "flowseal2":
            fs2 = flowseal2_dir()
            if fs2 is None:
                raise RuntimeError("не найден рантайм Flowseal 2.0.0")
            return parse_flowseal2_bat(Path(cand["preset"]), fs2_dir=fs2)
        return orch.read_preset_args(Path(cand["preset"]))

    def _orch_cwd(self, cand: Path) -> Path:
        if cand.get("kind") == "flowseal2":
            fs2 = flowseal2_dir()
            return (fs2 / "bin") if fs2 else self.zapret_dir
        return self.zapret_dir

    def _active_overrides(self, base_cand=None) -> list:
        """Активные per-host правила, совместимые с рантаймом базовой стратегии."""
        with self.lock:
            items = list(self.orch_hosts.values())
        if base_cand is None:
            base_cand = self._orch_base_cand()
        if not base_cand:
            return []
        fam = self._orch_family(base_cand)
        out = [copy.deepcopy(o) for o in items
               if o.get("flows") and o.get("family") == fam]
        out.sort(key=lambda o: float(o.get("added_at") or 0))
        return out

    def _host_probe_spec(self, host: str, port: int) -> dict:
        isip = orch.is_ip(host)
        hurl = f"[{host}]" if (isip and ":" in host) else host
        url = f"https://{hurl}/" if port == 443 else f"https://{hurl}:{port}/"
        return {"id": "host", "name": host, "type": "tcp", "url": url, "category": "blocked",
                "critical": True, "weight": 1.0, "port": int(port), "read": 4096, "insecure": isip}

    def _probe_host_h3(self, host: str, timeout: float = 6.0) -> dict:
        """HTTP/3 (QUIC) до хоста: проверяем QUIC-рукопожатие и HTTP-ответ (любой статус).
        Нужно для Roblox CDN (*.rbxcdn.com): TCP-проба зелёная, а по QUIC модели/скины не грузятся."""
        res = {"ok": False, "ttfb_ms": None, "status": 0, "error": ""}
        try:
            try:
                import aioquic  # noqa: F401
            except Exception:
                res["error"] = "HTTP/3: модуль aioquic не установлен"
                return res
            out = _h3_get(host, "/", timeout=max(float(timeout), 6.0),
                          local_port=_reserve_udp_port(getattr(self._prober, "pr", None)))
        except Exception as e:  # noqa: BLE001
            res["error"] = "HTTP/3: " + (type(e).__name__ + ": " + str(e))[:80]
            return res
        res["ttfb_ms"] = out.get("ms")
        res["status"] = int(out.get("status") or 0)
        if not out.get("ok"):
            res["error"] = "HTTP/3: " + str(out.get("error") or "ошибка")[:80]
            return res
        if not (100 <= res["status"] < 600):
            res["error"] = f"HTTP/3: HTTP {res['status'] or '—'}"
            return res
        res["ok"] = True
        return res

    def _probe_host_once(self, host: str, port: int, attempts: int = 2, timeout: float = 4.0) -> dict:
        need_h3 = int(port) == 443 and orch.host_uses_roblox_h3(host)
        if self.simulate:
            bad = bool(self.state["settings"].get("_sim_degrade"))
            ttfb = None if bad else round(120 + (abs(hash(host)) % 140), 1)
            res = {"n": attempts, "ok_count": 0 if bad else attempts, "best_ttfb": ttfb,
                   "error": "симуляция сбоя" if bad else ""}
            if need_h3:
                res["h3"] = {"ok": not bad, "ttfb_ms": ttfb, "status": 200 if not bad else 0,
                             "error": "" if not bad else "HTTP/3: симуляция сбоя"}
            return res
        spec = self._host_probe_spec(host, port)
        results = [self._prober.tcp(spec, timeout=timeout) for _ in range(max(1, attempts))]
        oks = [r for r in results if r.get("ok")]
        ttfb = min([r["ttfb_ms"] for r in oks if r.get("ttfb_ms") is not None], default=None)
        err = "" if oks else (results[0].get("error") or "нет ответа")
        res = {"n": len(results), "ok_count": len(oks), "best_ttfb": ttfb, "error": err}
        if need_h3:
            h3 = self._probe_host_h3(host, timeout=max(float(timeout), 6.0))
            res["h3"] = h3
            if not h3.get("ok"):
                res["error"] = (err + "; " if err else "") + str(h3.get("error") or "HTTP/3: нет ответа")
        return res

    @staticmethod
    def _host_meas_good(m: dict) -> bool:
        n = int(m.get("n") or 2)
        ok = int(m.get("ok_count") or 0)
        ttfb = m.get("best_ttfb")
        tcp_good = ok >= n or (ok >= 1 and ttfb is not None and ttfb <= 650)
        if not tcp_good:
            return False
        h3 = m.get("h3")
        if isinstance(h3, dict) and not h3.get("ok"):
            return False
        return True

    def _host_update(self, **kw):
        with self._host_lock:
            if self._host_status.get("running"):
                self._host_status.update(kw)

    def _host_finish(self, host: str, ok: bool, msg: str):
        self._orch_journal("host_fail", host=host, reason=msg[:200])
        self.add_log("warn" if ok else "err", f"Оркестратор: подбор для {host} — {msg}")

    def _orch_host_candidates(self, base) -> list:
        """Кандидаты для хоста: только из того же рантайма, что и базовая стратегия."""
        fam = self._orch_family(base)
        out = []
        for c in self.candidates:
            if c["id"] == base["id"]:
                continue
            if self._orch_family(c) != fam:
                continue
            out.append(c)
        return out

    def _build_host_override(self, base, cand, host: str, port: int, ips: list):
        try:
            spec, err = orch.make_override(
                self._cand_args(base), self._cand_args(cand), host, ips, port,
                base_cwd=self.zapret_dir, target_cwd=self._orch_cwd(cand),
                target_id=cand["id"], target_name=cand["name"], family=self._orch_family(base))
        except Exception as e:  # noqa: BLE001
            return None, str(e)
        return spec, err

    def _store_host(self, host: str, spec: dict, cand, note: str = ""):
        with self.lock:
            self.orch_hosts[host] = spec
        self._save_orch_hosts()
        mode = spec.get("mode", "override")
        self._orch_journal("host_done", host=host, strategy_id=(cand or {}).get("id", ""),
                           strategy=(cand or {}).get("name", ""), ttfb=spec.get("ttfb"),
                           base_ttfb=spec.get("base_ttfb"), mode=mode)
        h3 = spec.get("h3") or {}
        h3_txt = ""
        if h3.get("ok"):
            h3_txt = (f", HTTP/3 {round(h3['ttfb_ms'])} мс" if h3.get("ttfb_ms") is not None else ", HTTP/3 ок")
        if mode == "base":
            self.add_log("ok", f"Оркестратор: для {host} базовая стратегия уже работает{h3_txt} — отдельное правило не нужно")
        else:
            self.add_log("ok", f"Оркестратор: для {host} подобрана «{(cand or {}).get('name', '?')}» "
                               f"({spec.get('ttfb') or '—'} мс{h3_txt}) — правило для хоста добавлено")

    def _run_host_tuning(self, host: str, port: int, auto: bool = False):
        base = self._orch_base_cand()
        if not base:
            self._host_finish(host, False, "нет активной базовой стратегии")
            return
        fam = self._orch_family(base)
        cands = self._orch_host_candidates(base)
        if not cands:
            self._host_finish(host, False, "нет других стратегий того же рантайма")
            return

        # ---------- симуляция ----------
        if self.simulate:
            self._host_touched = True
            ips = [host] if orch.is_ip(host) else ["203.0.113.20"]
            for c in cands:
                spec, err = self._build_host_override(base, c, host, port, ips)
                if spec:
                    if int(port) == 443 and orch.host_uses_roblox_h3(host):
                        spec["h3"] = {"ok": True, "ttfb_ms": round(80 + (abs(hash(host)) % 60), 1),
                                      "status": 200, "error": ""}
                    spec.update({"ttfb": round(90 + (abs(hash(host + c["id"])) % 120), 1),
                                 "base_ttfb": None, "auto": auto, "tests": [], "checked_at": time.time()})
                    self._store_host(host, spec, c)
                    return
            self._host_finish(host, False, "не удалось собрать правило для хоста")
            return

        ips = orch.resolve_host(host)
        if not ips and not orch.is_ip(host):
            self._host_finish(host, False, f"не удалось разрешить домен {host} (проверьте DNS/имя)")
            return
        if orch.is_ip(host) and not ips:
            ips = [host]
        total = len(cands) + 1
        base_args = self._cand_args(base)
        base_ttfb = None
        results = []

        # 1) проверяем, не работает ли базовая стратегия для хоста сама (без per-host правил)
        self._host_update(stage=f"Проверяю базовую стратегию «{base['name']}»…", index=0, total=total,
                          current=base["name"], results=[])
        self._host_touched = True
        ok, err = self.winws.start(Path(base["preset"]), base["id"], base, overrides=None)
        if ok and not self._host_cancel.is_set():
            m = self._probe_host_once(host, port, attempts=2)
            base_ttfb = m.get("best_ttfb")
            if self._host_meas_good(m):
                spec = {"host": host, "port": port, "ips": ips, "is_ip": orch.is_ip(host), "family": fam,
                        "strategy_id": base["id"], "strategy_name": base["name"], "flows": [], "mode": "base",
                        "extra_lua": [], "extra_blob": [], "ttfb": m.get("best_ttfb"), "base_ttfb": base_ttfb,
                        "h3": m.get("h3"), "added_at": time.time(), "checked_at": time.time(),
                        "status": "ok", "fails": 0, "cooldown_until": 0, "auto": auto, "tests": []}
                self._store_host(host, spec, base, "base")
                return

        # 2) перебираем стратегии того же рантайма, пока одна не заработает для хоста
        deadline = time.time() + 150.0
        found = None
        for idx, c in enumerate(cands):
            if self._host_cancel.is_set() or time.time() > deadline:
                break
            self._host_update(stage="Проверяю стратегии для хоста…", index=idx + 1, total=total,
                              current=c["name"], results=results[-12:])
            self._host_touched = True
            ok, err = self.winws.start(Path(c["preset"]), c["id"], c, overrides=None)
            if not ok:
                results.append({"id": c["id"], "name": c["name"], "ok": False, "ttfb": None,
                                "error": (err or "не запустилась")[:120]})
                continue
            m = self._probe_host_once(host, port, attempts=2)
            good = self._host_meas_good(m)
            results.append({"id": c["id"], "name": c["name"], "ok": good, "ttfb": m.get("best_ttfb"),
                            "ok_count": m.get("ok_count"), "error": m.get("error", "")})
            if good:
                spec, e = self._build_host_override(base, c, host, port, ips)
                if spec:
                    spec.update({"ttfb": m.get("best_ttfb"), "base_ttfb": base_ttfb, "auto": auto,
                                 "h3": m.get("h3"), "tests": results[-12:], "checked_at": time.time()})
                    found = (c, spec)
                    break
        self._host_update(results=results[-12:])
        if self._host_cancel.is_set():
            self._orch_journal("host_cancelled", host=host)
            self.add_log("warn", f"Оркестратор: подбор для {host} отменён")
            return
        if found:
            self._store_host(host, found[1], found[0])
        else:
            self._host_finish(host, False, "ни одна стратегия не подошла для хоста")

    def _host_tuning_worker(self, host: str, port: int, auto: bool = False):
        try:
            got = self._diag_lock.acquire(timeout=12)
            if not got:
                self._host_finish(host, False, "мониторинг занят, повторите позже")
                return
            try:
                self._run_host_tuning(host, port, auto)
            finally:
                self._diag_lock.release()
        except Exception as e:  # noqa: BLE001
            self._host_finish(host, False, f"ошибка: {e}")
        finally:
            with self._host_lock:
                self._host_running = False
                self._host_status = {"running": False, "host": host, "stage": "done", "index": 0, "total": 0,
                                     "current": "", "results": self._host_status.get("results") or []}
            if self._host_touched:
                self._restore_active_after_host_tune()
            self._persist()

    def _restore_active_after_host_tune(self):
        with self.lock:
            cid = self.state["status"]["active_id"]
            cand = self._cand(cid) if cid else None
        if not cand:
            return
        ov = self._active_overrides(cand)
        try:
            with self._engine_lock:
                ok, err = self.winws.start(Path(cand["preset"]), cand["id"], cand, overrides=ov or None)
            if not ok:
                self.add_log("err", f"Не удалось перезапустить «{cand['name']}» с per-host правилами: {err[:160]}")
        except Exception as e:  # noqa: BLE001
            self.add_log("err", f"Ошибка перезапуска стратегии после подбора для хоста: {e}")
        with self.lock:
            self.state["monitor"]["next_check"] = time.time() + 3.0
            self.state["monitor"]["host_next"] = time.time() + 5.0
        self._persist()

    def orch_start_host_tune(self, raw_host: str, port: int = 443):
        host = orch.normalize_host(raw_host)
        if not orch.is_valid_host(host):
            return False, "Укажите домен (например, rutracker.org) или IP-адрес"
        try:
            port = int(port or 443)
        except Exception:
            return False, "Некорректный порт"
        if not (1 <= port <= 65535):
            return False, "Некорректный порт"
        if not self.allow_control:
            return False, "Нужны права администратора"
        if self.state["settings"].get("engine_mode") == "orchestrator":
            return False, ("Правила для сайтов доступны в режиме движка winws2: оркестратор "
                           "сам выбирает стратегии по хостам")
        with self.lock:
            if self.state["tuning"]["running"]:
                return False, "Сейчас идёт общий автоподбор — дождитесь завершения"
            if not self._orch_base_cand():
                return False, "Сначала примените базовую стратегию (автоподбор или вручную)"
            with self._host_lock:
                if self._host_running:
                    return False, "Подбор для хоста уже выполняется"
                self._host_running = True
                self._host_cancel = threading.Event()
                self._host_touched = False
                self._host_status = {"running": True, "host": host, "stage": "Подготовка…", "index": 0,
                                     "total": 0, "current": "", "results": [], "port": port, "auto": False}
        self.add_log("info", f"Оркестратор: подбор стратегии для хоста {host}" + (f":{port}" if port != 443 else "") + "…")
        self._orch_journal("host_start", host=host, port=port)
        t = threading.Thread(target=self._host_tuning_worker, args=(host, port, False), daemon=True,
                             name="zaptune-host-tune")
        self._host_thread = t
        t.start()
        return True, ""

    def orch_cancel_host_tuning(self):
        with self._host_lock:
            if not self._host_running:
                return False, "Подбор для хоста не запущен"
            self._host_cancel.set()
        return True, ""

    def orch_remove_host(self, raw_host: str):
        host = orch.normalize_host(raw_host)
        with self.lock:
            if host not in self.orch_hosts:
                return False, "Правило для хоста не найдено"
        with self._host_lock:
            if self._host_running:
                return False, "Идёт подбор для хоста — дождитесь завершения"
        with self.lock:
            self.orch_hosts.pop(host, None)
        self._save_orch_hosts()
        self._orch_journal("host_removed", host=host)
        self.add_log("info", f"Оркестратор: правило для {host} удалено")
        if self.allow_control and self.state["status"]["active_id"]:
            self._restore_active_after_host_tune()
        return True, ""

    def orch_check_host(self, raw_host: str):
        host = orch.normalize_host(raw_host)
        with self.lock:
            spec = copy.deepcopy(self.orch_hosts.get(host))
        if not spec:
            return False, "Правило для хоста не найдено"
        port = int(spec.get("port") or 443)
        m = self._probe_host_once(host, port, attempts=2)
        good = self._host_meas_good(m)
        with self.lock:
            cur = self.orch_hosts.get(host)
            if cur is not None:
                cur["checked_at"] = time.time()
                if m.get("best_ttfb"):
                    cur["ttfb"] = m["best_ttfb"]
                if m.get("h3") is not None:
                    cur["h3"] = m.get("h3")
                cur["status"] = "ok" if good else "broken"
                cur["fails"] = 0 if good else int(cur.get("fails") or 0) + 1
        self._save_orch_hosts()
        self._orch_journal("host_check", host=host, ok=good, ttfb=m.get("best_ttfb"))
        return good, ("" if good else ("Хост не отвечает: " + (m.get("error") or "нет ответа")[:120]))

    def _host_monitor_worker(self, settings: dict):
        """Периодическая проверка хостов с per-host правилами; при сбое — переподбор правила."""
        try:
            if self.state["settings"].get("engine_mode") == "orchestrator":
                return  # в режиме официального оркестратора per-host правила не используются
            with self.lock:
                hosts = [copy.deepcopy(o) for o in self.orch_hosts.values()]
            base = self._orch_base_cand()
            fam = self._orch_family(base) if base else None
            broken = []
            for o in hosts:
                if not (o.get("flows") or o.get("mode") == "base") or o.get("family") != fam:
                    continue
                host = o["host"]
                port = int(o.get("port") or 443)
                try:
                    m = self._probe_host_once(host, port, attempts=2)
                except Exception:
                    continue
                good = self._host_meas_good(m)
                with self.lock:
                    cur = self.orch_hosts.get(host)
                    if cur is None:
                        continue
                    cur["checked_at"] = time.time()
                    if good:
                        cur["fails"] = 0
                        cur["status"] = "ok"
                        if m.get("best_ttfb"):
                            cur["ttfb"] = m["best_ttfb"]
                        if m.get("h3") is not None:
                            cur["h3"] = m.get("h3")
                    else:
                        cur["fails"] = int(cur.get("fails") or 0) + 1
                        cur["status"] = "broken" if cur["fails"] >= 2 else "warn"
                        self._orch_journal("host_fail_check", host=host, fails=cur["fails"], error=m.get("error", ""))
                        if cur["fails"] >= 2 and time.time() >= float(cur.get("cooldown_until") or 0):
                            cur["cooldown_until"] = time.time() + 300
                            broken.append((host, port))
            if any(hosts):
                self._save_orch_hosts()
            if not broken or not settings.get("auto_retune", True):
                return
            # защита звонков: не перезапускаем winws2 для переподбора правила, пока идёт звонок Discord
            blocked, vreason = self.voice_guard_active()
            if blocked:
                with self.lock:
                    for host, _port in broken:
                        cur = self.orch_hosts.get(host)
                        if cur is not None:
                            cur["cooldown_until"] = time.time() + 30
                self._save_orch_hosts()
                self._orch_journal("voice_defer", host=broken[0][0], reason=vreason[:120])
                self._voice_deferred_log(reason=vreason)
                return
            for host, port in broken:
                if self._host_running or self._cancel_tuning.is_set() or self._stop.is_set():
                    return
                self.add_log("warn", f"Оркестратор: хост {host} перестал работать — переподбираю правило")
                with self._host_lock:
                    if self._host_running:
                        return
                    self._host_running = True
                    self._host_cancel = threading.Event()
                    self._host_touched = False
                    self._host_status = {"running": True, "host": host, "stage": "Автопереподбор…", "index": 0,
                                         "total": 0, "current": "", "results": [], "port": port, "auto": True}
                self._orch_journal("host_start", host=host, port=port, auto=True)
                got = self._diag_lock.acquire(timeout=12)
                try:
                    if got:
                        self._run_host_tuning(host, port, True)
                    else:
                        self._host_finish(host, False, "мониторинг занят")
                finally:
                    if got:
                        self._diag_lock.release()
                with self._host_lock:
                    self._host_running = False
                    self._host_status = {"running": False, "host": host, "stage": "done", "index": 0,
                                         "total": 0, "current": "", "results": self._host_status.get("results") or []}
                if self._host_touched:
                    self._restore_active_after_host_tune()
                self._persist()
        except Exception as e:  # noqa: BLE001
            self.add_log("warn", f"Оркестратор: ошибка проверки хостов: {e}")

    # ---------- apply ----------
    def _accepted_ids_for(self, cid, prev_active=None) -> list:
        """id проб, которые проваливаются у выбранной стратегии и считаются «уже принятыми».

        Если сервис не работает ни под одной стратегией (например, домен не резолвится или
        заблокирован без обхода), мониторинг не должен запускать бесконечный переподбор:
        такие провалы запоминаются для активной стратегии, и плохой проверкой считаются
        только НОВЫЕ провалы (или ухудшение оценки ниже порога).
        """
        if prev_active == cid:
            # та же стратегия применяется повторно (запуск, VPN, отмена) — помним, что уже принято
            return list(self.state["monitor"].get("accepted_fail_ids") or [])
        for r in self.state["tuning"]["results"]:
            if r.get("id") == cid and r.get("probes"):
                return sorted({p["id"] for p in r["probes"]
                               if not p.get("ok") and p.get("id") in QUICK_IDS
                               and (p.get("critical") or p.get("category") == "normal" or p.get("type") == "stun")})
        return []

    def apply_candidate(self, cid, reason="manual", baseline=None, during_tuning=False):
        with self.lock:
            if not self.allow_control:
                return False, "Нужны права администратора"
            if self.state["tuning"]["running"] and not during_tuning:
                return False, "Сейчас идёт подбор"
            if getattr(self, "_host_running", False):
                return False, "Идёт подбор для хоста — дождитесь завершения"
            if (self.state["settings"].get("engine_mode") or "winws2") == "orchestrator":
                # движок — официальный оркестратор Zapret: вместо пресета запускаем orchestra runtime
                official = True
            else:
                official = False
            if not official:
                cand = self._cand(cid)
                if not cand:
                    return False, "Кандидат не найден"
        if official:
            return self._apply_official_orchestra(reason=reason, baseline=baseline)
        overrides = self._active_overrides(cand)
        with self._engine_lock:
            if not self.simulate:
                if self.winws.official_gui_running():
                    self.winws.kill_official()
                    self.add_log("warn", "Zapret GUI закрыт, чтобы не конфликтовать за winws2")
                self.winws.kill_winws()
                ok, err = self.winws.start(Path(cand["preset"]), cand["id"], cand, overrides=overrides or None)
                if not ok:
                    self.add_log("err", f"Не удалось запустить «{cand['name']}»: {err[:200]}")
                    return False, err
                # официальный GUI (и его Telegram-прокси) мог быть только что закрыт — поднимаем свой
                threading.Thread(target=self._maybe_start_tgproxy, args=("auto",), daemon=True).start()
            else:
                self.winws.start(Path(cand["preset"] or cand["name"]), cand["id"], cand, overrides=overrides or None)

        if baseline is None:
            with self.lock:
                for r in self.state["tuning"]["results"]:
                    if r.get("id") == cid and r.get("score") is not None:
                        baseline = r["score"]
                        break
        with self.lock:
            prev_active = self.state["status"].get("active_id")
            accepted = self._accepted_ids_for(cid, prev_active)
            self.state["status"]["active_id"] = cid
            self.state["status"]["engine_off"] = False
            self.state["status"]["mode"] = ("tuning" if (during_tuning and self.state["tuning"]["running"])
                                            else ("monitoring" if self.state["settings"]["monitor_enabled"] else "idle"))
            self.state["monitor"]["accepted_fail_ids"] = accepted
            self.state["monitor"]["consecutive_bad"] = 0
            self.state["monitor"]["degraded_reason"] = ""
            self.state["monitor"]["last_check"] = None
            self.state["monitor"]["last_result"] = {}
            self.state["monitor"]["probes"] = []
            self.state["monitor"]["next_check"] = time.time() + (2.0 if baseline is not None else 0.5)
            if baseline is not None:
                self.state["monitor"]["baseline"] = float(baseline)
                self.state["monitor"]["score"] = float(baseline)
                self.state["monitor"]["health"] = float(baseline)
            self._orch_on_apply(cid, reason, baseline)
        self.add_log("ok", f"Активная стратегия: «{cand['name']}»" +
                     (" (вручную)" if reason == "manual" else " (автоподбор)" if reason in ("tune", "auto") else
                      " (оркестратор)" if reason == "orchestrator" else " (при запуске)" if reason == "startup" else
                      " (обновление фильтров VPN)" if reason == "vpn" else
                      " (лучше работающей — подбор продолжается)" if reason == "live" else ""))
        try:
            if self.analytics is not None:
                lr = self.state["monitor"].get("last_result") or {}
                self.analytics.track("strategy_applied", id=cid, reason=reason, engine_mode="winws2",
                                     score=baseline, active_score=lr.get("score"), crit_fail=lr.get("crit_fail"))
        except Exception:
            pass
        self._persist()
        return True, ""

    def kill_official(self):
        if self.simulate:
            return False, "Симуляция"
        if not self.admin:
            return False, "Нужны права администратора"
        with self._engine_lock:
            if self.winws.official_gui_running():
                self.winws.kill_official()
                self.add_log("warn", "Zapret GUI и его winws2 закрыты")
                threading.Thread(target=self._maybe_start_tgproxy, args=("auto",), daemon=True).start()
                return True, ""
            self.winws.kill_winws()
        return True, ""

    # ---------- diagnostics ----------
    def probe_now(self):
        with self.lock:
            if self.state["diagnostics"]["running"]:
                return False, "Диагностика уже идёт"
            self.state["diagnostics"]["running"] = True
        self.add_log("info", "Диагностика текущей сети…")
        t = threading.Thread(target=self._diagnostic_worker, daemon=True)
        self._diagnostic_thread = t
        t.start()
        return True, ""

    def _diagnostic_worker(self):
        try:
            if self.simulate:
                probes = self._simulate_probes({"id": "diagnostic"})
            else:
                probes = run_suite(FULL_PROBES, self._prober, retries=2)
            sc = score_results(probes)
            with self.lock:
                self.state["diagnostics"] = {"running": False, "at": time.time(),
                                             "probes": probes, "summary": sc}
                if not self.allow_control:
                    self.state["monitor"]["probes"] = probes
                    self.state["monitor"]["last_check"] = time.time()
                    self.state["monitor"]["score"] = sc["score"]
                    self.state["monitor"]["health"] = sc["health"]
                    self.state["monitor"]["last_result"] = sc
            self.add_log("info", f"Диагностика: оценка {sc['score']}, пройдено {sc['ok_count']}/{sc['total']}, голос {sc['voice_rtt'] or '—'} мс")
        except Exception as e:
            with self.lock:
                self.state["diagnostics"]["running"] = False
            self.add_log("err", f"Ошибка диагностики: {e}")

    # ---------- monitor ----------
    def _monitor_loop(self):
        while not self._stop.is_set():
            if self._stop.wait(0.5):
                break
            try:
                self._monitor_tick()
            except Exception as e:
                try:
                    self.add_log("err", f"Ошибка мониторинга: {e}")
                except Exception:
                    pass

    def _monitor_tick(self):
        with self.lock:
            settings = dict(self.state["settings"])
            tuning_running = self.state["tuning"]["running"]
            active = self.state["status"]["active_id"]
            mode = self.state["status"]["mode"]
            next_check = self.state["monitor"].get("next_check") or 0
            diag_running = self.state["diagnostics"]["running"]
            engine_off = bool(self.state["status"].get("engine_off"))
        now = time.time()
        if (self.allow_control and not self.simulate and not tuning_running
                and now >= self._tg_retry_at):
            try:
                tg = self.tgproxy
                if tg.cfg.get("auto_start") and not tg.running and not tg.starting:
                    self._tg_retry_at = now + 5
                    # пока открыт официальный Zapret GUI, его прокси держит порт — ждём
                    if not self.winws.official_gui_running():
                        threading.Thread(target=self._maybe_start_tgproxy, args=("auto",), daemon=True).start()
            except Exception:
                pass
        if getattr(self, "_host_running", False):
            return  # идёт подбор для хоста — не мешаем (он сам перезапустит winws2)
        if engine_off:
            return  # движок остановлен вручную — никаких проверок и перезапусков, пока не включат обратно
        if (self.allow_control and not tuning_running and settings.get("monitor_enabled")
                and settings.get("engine_mode") != "orchestrator"
                and self.orch_hosts and now >= float(self.state["monitor"].get("host_next") or 0)):
            with self.lock:
                self.state["monitor"]["host_next"] = now + max(20, int(settings.get("monitor_interval", 45)))
            threading.Thread(target=self._host_monitor_worker, args=(dict(settings),), daemon=True,
                             name="zaptune-host-mon").start()
        if not self.allow_control or tuning_running or not settings.get("monitor_enabled"):
            return
        if not active:
            return
        if now < next_check:
            return
        if not self.simulate and self.winws.official_gui_running():
            # официальный GUI сейчас владеет winws2 — не мешаем и не перезапускаем
            with self.lock:
                self.state["monitor"]["next_check"] = now + 5
            return
        with self._diag_lock:
            if self.state["diagnostics"]["running"]:
                with self.lock:
                    self.state["monitor"]["next_check"] = now + 3
                return
            # если winws2 неожиданно упал — перезапускаем активную стратегию
            if not self.simulate and not self.winws.is_running():
                with self._engine_lock:
                    with self.lock:
                        active = self.state["status"]["active_id"]
                        mode_now = self.state["settings"].get("engine_mode") or "winws2"
                        skip_restart = bool(self.state["tuning"]["running"] or self.state["status"].get("engine_off"))
                    # перепроверяем под блокировкой: пока ждали, apply_candidate/отмена подбора мог уже
                    # запустить winws2 — второй параллельный запуск убил бы его (kill_winws)
                    if not skip_restart and not self.winws.is_running():
                        if active == "orchestra" or mode_now == "orchestrator":
                            self.add_log("warn", "winws2 не запущен — перезапускаю оркестратор")
                            ok, err = self._apply_official_orchestra(reason="auto", baseline=self.state["monitor"].get("baseline"))
                            if not ok:
                                self.add_log("err", f"Перезапуск не удался: {str(err)[:160]}")
                                with self.lock:
                                    self.state["monitor"]["next_check"] = now + 5
                                return
                        else:
                            cand = self._cand(active)
                            if cand:
                                self.add_log("warn", "winws2 не запущен — перезапускаю активную стратегию")
                                ok, err = self.winws.start(Path(cand["preset"]), cand["id"], cand,
                                                           overrides=self._active_overrides(cand) or None)
                                if not ok:
                                    self.add_log("err", f"Перезапуск не удался: {err[:160]}")
                                    with self.lock:
                                        self.state["monitor"]["next_check"] = now + 5
                                    return
            if self.simulate:
                cand = self._cand(active) or {"id": "orchestra" if active == "orchestra" else "x"}
                # при симуляции немного «ломаем» одну из лучших стратегий через некоторое время
                probes = self._simulate_probes(cand)
                if settings.get("_sim_degrade"):
                    for p in probes:
                        if p["type"] == "stun":
                            p.update({"ok": False, "rtt_ms": None, "replies": 0, "loss": 1.0, "error": "нет ответа STUN"})
            else:
                probes = run_suite(QUICK_PROBES, self._prober, retries=2)
            sc = score_results(probes)
            with self.lock:
                mon = self.state["monitor"]
                mon["checks"] += 1
                mon["last_check"] = time.time()
                mon["next_check"] = time.time() + max(10, int(settings.get("monitor_interval", 45)))
                mon["probes"] = probes
                mon["last_result"] = sc
                mon["health"] = sc["health"]
                mon["score"] = sc["score"]
                if not mon["baseline"] or mon["baseline"] <= 0:
                    mon["baseline"] = sc["score"]
                baseline = float(mon["baseline"])
                # провалы, уже принятые для активной стратегии (сервис не работает ни под одной стратегией —
                # см. accepted_fail_ids), не считаем новой деградацией: иначе переподбор шёл бы по кругу
                accepted = set(mon.get("accepted_fail_ids") or [])
                # в режиме оркестратора критичные провалы никогда не «принимаем»: если Discord/YouTube/
                # Roblox реально не работают, оркестратор не должен помечать канал рабочим и молчать —
                # он перепроверит, сбросит закрепление проблемного хоста и переобучится
                if settings.get("engine_mode") == "orchestrator" and accepted:
                    crit_ids = {p.get("id") for p in QUICK_PROBES if p.get("critical")}
                    drop = accepted & crit_ids
                    if drop:
                        accepted -= drop
                        mon["accepted_fail_ids"] = sorted(accepted)
                # проба снова прошла — сервис работает, снимаем с неё статус «принятого провала»:
                # если она сломается позже, это уже новая деградация
                passed_now = {p.get("id") for p in probes if p.get("ok")}
                if accepted & passed_now:
                    accepted -= passed_now
                    mon["accepted_fail_ids"] = sorted(accepted)
                failed_new = [p for p in probes if not p.get("ok") and p.get("id") not in accepted]
                crit_new = sum(1 for p in failed_new if p.get("critical"))
                normal_new = sum(1 for p in failed_new if p.get("category") == "normal")
                bad_reasons = []
                if crit_new > 0:
                    bad_reasons.append(f"критичных провалов: {crit_new}")
                if normal_new > 0:
                    bad_reasons.append(f"обычные сайты: {normal_new}")
                # голос — по непринятым провалам (принятый резервный STUN не должен «ломать» проверку)
                v_ok = [p for p in probes if p.get("type") == "stun" and p.get("ok")]
                v_fail = [p for p in probes if p.get("type") == "stun" and not p.get("ok")
                          and (p.get("critical") or p.get("id") not in accepted)]
                v_tries = sum(int(p.get("tries") or 0) for p in v_ok) + sum(int(p.get("tries") or 0) for p in v_fail)
                v_repl = sum(int(p.get("replies") or 0) for p in v_ok)
                v_loss = (1.0 - v_repl / float(v_tries)) if v_tries else 0.0
                v_rtts = [(float(p["rtt_ms"]), float(p.get("weight") or 1.0))
                          for p in v_ok if p.get("rtt_ms") is not None]
                v_w = sum(w for _, w in v_rtts)
                v_rtt = (sum(r * w for r, w in v_rtts) / v_w) if v_w else None
                if v_rtt is not None and v_rtt > 500:
                    bad_reasons.append(f"голос RTT {round(v_rtt, 1)} мс")
                if v_loss and v_loss > 0.34:
                    bad_reasons.append(f"потери UDP {int(v_loss * 100)}%")
                if baseline and sc["score"] < max(55.0, baseline * 0.72):
                    bad_reasons.append(f"оценка {sc['score']} < {round(max(55.0, baseline * 0.72), 1)}")
                bad = bool(bad_reasons)
                if bad:
                    mon["consecutive_bad"] += 1
                    mon["degraded_reason"] = "; ".join(bad_reasons)
                    # провал реальный — не показываем «канал в норме», даже если что-то попало в accepted
                    self.state["orchestrator"]["locked"] = False
                else:
                    mon["consecutive_bad"] = 0
                    mon["degraded_reason"] = ""
                hist = mon["history"]
                hist.append({"t": time.time(), "score": sc["score"], "health": sc["health"],
                             "ttfb": sc["avg_ttfb"], "voice_rtt": sc["voice_rtt"],
                             "voice_loss": sc["voice_loss"], "crit_fail": sc["crit_fail"],
                             "ok": sc["ok_count"], "total": sc["total"]})
                if len(hist) > 180:
                    del hist[:len(hist) - 180]
                consecutive = mon["consecutive_bad"]
                cooldown_ok = time.time() >= mon.get("cooldown_until", 0)
                orch_mode = settings.get("engine_mode") == "orchestrator"
                # Хорошая проверка после сбоя — снимаем подозрение, фиксируем «канал в норме»
                # (только если реально нет провалов критичных/обычных проверок)
                if (orch_mode and not bad and not sc.get("crit_fail") and not sc.get("normal_fail")
                        and self.state["orchestrator"].get("active")
                        and not self.state["orchestrator"].get("locked")):
                    self.state["orchestrator"]["locked"] = True
                    self._orch_journal("locked", id=active, score=sc["score"])
                    self.add_log("ok", f"Оркестратор: канал в норме (оценка {sc['score']})")
            if bad:
                try:
                    if self.analytics is not None:
                        self.analytics.track("monitor_degraded", engine_mode=settings.get("engine_mode") or "winws2",
                                             score=sc.get("score"), crit_fail=sc.get("crit_fail"),
                                             normal_fail=sc.get("normal_fail"), voice_fail=sc.get("voice_fail"),
                                             worst_ttfb=sc.get("worst_ttfb"), slow_pen=sc.get("slow_pen"),
                                             failed_ids=[p.get("id") for p in probes if not p.get("ok")][:12],
                                             consecutive=consecutive)
                except Exception:
                    pass
                self.add_log("warn", f"Мониторинг: деградация ({'; '.join(bad_reasons)}) [{consecutive}/2]")
                if consecutive == 1 and settings.get("auto_retune", True):
                    if orch_mode:
                        # Официальный оркестратор Zapret: перепроверяем почти сразу, а не через минуту —
                        # так сразу видно, разовый это сбой или нет; если сбой подтвердится,
                        # оркестратор перезапустится (не чаще раза в 5 минут).
                        retry_s = 5.0
                        with self.lock:
                            self.state["monitor"]["next_check"] = time.time() + retry_s
                            self.state["orchestrator"]["locked"] = False
                            self._orch_journal("suspect", id=active, reason="; ".join(bad_reasons)[:160],
                                               retry_in=retry_s)
                        self.add_log("warn", "Оркестратор: похоже на сбой — перепроверю почти сразу "
                                             f"(через {retry_s:g} с); если сбой подтвердится, перезапущу оркестратор")
                        self._persist()
                        return
                    # winws2: перепроверка только через минуту: одиночный обрыв связи (или кратковременный
                    # сбой сервиса) не должен запускать переподбор стратегии.
                    with self.lock:
                        self.state["monitor"]["next_check"] = time.time() + 60.0
                    self.add_log("warn", "Похоже на разовый сбой — перепроверю соединение через 60 с; "
                                         "переподбор/переключение запущу только если сбой подтвердится")
                    self._persist()
                    return
            if consecutive >= 2 and settings.get("auto_retune", True) and not self._cancel_tuning.is_set():
                # Защита звонков: пока идёт голосовой звонок Discord, не перезапускаем winws2 автоматически
                blocked, vreason = self.voice_guard_active()
                if blocked:
                    with self.lock:
                        self.state["monitor"]["next_check"] = time.time() + 20.0
                        self._orch_journal("voice_defer", reason=vreason[:120])
                    self._voice_deferred_log(reason=vreason)
                    self._persist()
                    return
                gname = self.game_guard_name()
                if gname:
                    # Защита игры: пока запущен Roblox Player, не перезапускаем winws2 автоподбором
                    with self.lock:
                        self.state["monitor"]["next_check"] = time.time() + 20.0
                        self._orch_journal("game_defer", name=gname)
                    self._game_deferred_log(gname)
                    self._persist()
                    return
                if orch_mode:
                    # Официальный оркестратор Zapret: заново запускаем orchestra runtime (он сам
                    # переберёт стратегии для хостов), но не чаще раза в 5 минут.
                    if cooldown_ok:
                        with self.lock:
                            self.state["monitor"]["cooldown_until"] = time.time() + 300
                            self._orch_journal("orch_restart", reason="; ".join(bad_reasons)[:160])
                        self.add_log("warn", "Оркестратор: сбой подтверждён (после быстрой перепроверки) — "
                                             "перезапускаю оркестратор")
                        self._apply_official_orchestra(reason="auto", baseline=self.state["monitor"].get("baseline"))
                        self._persist()
                        return
                elif cooldown_ok:
                    self.add_log("warn", "Подтверждённая деградация — запускаю фоновый переподбор")
                    self.start_tuning(reason="auto")
                    return
            self._persist()

    # ---------- settings ----------
    # ---------- аналитика (анонимная, opt-in) ----------
    def analytics_status(self) -> dict:
        try:
            return self.analytics.status() if self.analytics is not None else {"consent": "unknown"}
        except Exception:
            return {"consent": "unknown"}

    def analytics_set_consent(self, choice: str):
        if self.analytics is None:
            return False, "Аналитика недоступна"
        return self.analytics.set_consent(choice)

    def analytics_flush(self):
        if self.analytics is None:
            return False, "Аналитика недоступна"
        return self.analytics.flush(force=True)

    def update_settings(self, patch: dict):
        new_analytics_url = None
        with self.lock:
            s = self.state["settings"]
            if "analytics_url" in patch:
                new_analytics_url = str(patch.get("analytics_url") or "").strip()[:500]
                s["analytics_url"] = new_analytics_url
            if "monitor_interval" in patch:
                try:
                    s["monitor_interval"] = int(clamp(int(patch["monitor_interval"]), 15, 600))
                except Exception:
                    pass
            if "auto_retune" in patch:
                s["auto_retune"] = bool(patch["auto_retune"])
            if "monitor_enabled" in patch:
                s["monitor_enabled"] = bool(patch["monitor_enabled"])
                if self.state["status"]["active_id"]:
                    self.state["status"]["mode"] = "monitoring" if s["monitor_enabled"] else "idle"
                if s["monitor_enabled"]:
                    self.state["monitor"]["next_check"] = time.time() + 1.0
            if "auto_apply_on_start" in patch:
                s["auto_apply_on_start"] = bool(patch["auto_apply_on_start"])
            if "voice_guard" in patch:
                s["voice_guard"] = bool(patch["voice_guard"])
            new_mode = patch.get("engine_mode")
        if new_analytics_url is not None:
            try:
                if self.analytics is not None:
                    self.analytics.set_endpoint(new_analytics_url)
            except Exception:
                pass
        if new_mode in ("winws2", "orchestrator"):
            ok, err = self.set_engine_mode(new_mode)
            if not ok:
                return False, err
        with self.lock:
            self.add_log("info", "Настройки обновлены")
        self._persist()
        return True, ""
