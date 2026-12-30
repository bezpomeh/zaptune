# -*- coding: utf-8 -*-
"""ZapTune: per-host оркестратор — сборка конфига winws2 с правилами для конкретных хостов.

Идея: базовый пресет A работает для всего трафика, а для проблемного домена/IP H
в начало конфига (профили проверяются по порядку, побеждает первый подходящий)
вставляются профили с действиями из выбранной под H стратегии S:

    --new
    --name=ZapTune Orch: example.com (tcp)
    --filter-tcp=80,443
    --hostlist-domains=example.com      (или --ipset-ip=<ip> для IP-цели)
    <действия из профиля S, который сработал бы для H: --out-range, --payload, --lua-desync...>

Модуль не запускает winws2 — только разбирает конфиги-аргументы, эмулирует, какой
профиль стратегии S соответствует цели, и собирает итоговый список аргументов.
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import socket
import threading
import time
from pathlib import Path

# Аргументы уровня профиля (всё остальное до первого из них — глобальные опции)
_PROFILE_PREFIXES = (
    "--new", "--name=", "--template", "--import=", "--skip", "--cookie", "--filter-",
    "--hostlist", "--ipset", "--payload=", "--out-range=", "--in-range=", "--lua-desync=",
)
_ACTION_PREFIXES = ("--payload=", "--out-range=", "--in-range=", "--lua-desync=")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9а-яё](?:[a-z0-9а-яё-]{0,61}[a-z0-9а-яё])?\.)+[a-zа-яё]{2,63}$", re.I)

_cache_lock = threading.Lock()
_hostlist_cache: dict = {}
_ipset_cache: dict = {}

# Домены Roblox: сайт/API, CDN ассетов и скинов (*.rbxcdn.com). В оркестраторе HTTP/3 (QUIC)
# к ним нельзя десинкать: Roblox Player качает модели/скины/GUI по UDP 443, и fake-стратегии
# ломают загрузку (часть моделек остаётся серой). В РФ Roblox не блокируется — пропускаем как есть.
ROBLOX_DOMAINS = (
    "roblox.com", "robloxlabs.com", "robloxapp.com", "roblox.org", "roblox.net",
    "rbxcdn.com", "rbxcdn.biz", "rbxcdn.cc", "rbxcdn.co", "rbxcdn.dev",
    "rbxcdn.fun", "rbxcdn.gg", "rbxcdn.io", "rbxcdn.me", "rbxcdn.net",
    "rbxcdn.one", "rbxcdn.online", "rbxcdn.org", "rbxcdn.services", "rbxcdn.site",
    "rbxcdn.space", "rbxcdn.store", "rbxcdn.tech", "rbxcdn.today", "rbxcdn.tv",
    "rbxcdn.us", "rbxcdn.work", "rbxcdn.world", "rbxcdn.xyz",
    "rbx.com", "rbxinfra.net", "rbxlabs.com", "rbxtrk.com",
    "rblx.com", "rblx.co", "rblx.org", "blox.com",
)
ROBLOX_CDN_DOMAINS = tuple(d for d in ROBLOX_DOMAINS if d.startswith("rbxcdn."))


def host_in_domains(host: str, domains) -> bool:
    host = str(host or "").strip().lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


def is_roblox_host(host: str) -> bool:
    return host_in_domains(host, ROBLOX_DOMAINS)


def host_uses_roblox_h3(host: str) -> bool:
    return host_in_domains(host, ROBLOX_CDN_DOMAINS)


def unquote(a: str) -> str:
    a = str(a).strip()
    if len(a) >= 2 and ((a[0] == "'" and a[-1] == "'") or (a[0] == '"' and a[-1] == '"')):
        return a[1:-1]
    return a


def quote_arg(a: str) -> str:
    """Аргумент для файла-конфига winws2 (по одному на строку)."""
    a = str(a).strip()
    if not a:
        return ""
    if len(a) >= 2 and a[0] == "'" and a[-1] == "'":
        return a
    if any(ch.isspace() for ch in a):
        return "'" + a.replace("'", "") + "'"
    return a


def format_config(args: list) -> str:
    out = []
    for a in args:
        q = quote_arg(a)
        if q:
            out.append(q)
    return "\n".join(out) + "\n"


def read_preset_args(preset_path: Path) -> list:
    """Текстовый пресет zapret → логические аргументы (без кавычек и комментариев)."""
    out = []
    for raw in Path(preset_path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        out.append(unquote(line))
    return out


def _is_profile_arg(a: str) -> bool:
    return a.startswith(_PROFILE_PREFIXES)


def _is_template_args(args: list) -> bool:
    return any(a == "--template" or a.startswith("--template=") for a in args)


def _template_name(args: list):
    for a in args:
        if a.startswith("--template="):
            return a[len("--template="):].strip() or None
    for a in args:
        if a.startswith("--name="):
            return a[len("--name="):].strip() or None
    return None


def parse_config(args: list) -> tuple:
    """Список аргументов → (globals, profiles).

    profiles: [{"args": [...], "template": bool, "name": str, "new_name": str}]
    """
    blocks = []
    cur, cur_new_name = [], ""
    for raw in args:
        a = unquote(raw)
        if a == "--new" or a.startswith("--new="):
            blocks.append((cur, cur_new_name))
            cur, cur_new_name = [], (a[len("--new="):].strip() if a.startswith("--new=") else "")
            continue
        cur.append(a)
    blocks.append((cur, cur_new_name))
    globals_, profiles = [], []
    first, first_new = blocks[0]
    idx = next((i for i, a in enumerate(first) if _is_profile_arg(a)), len(first))
    globals_ = first[:idx]
    first_prof = first[idx:]
    if first_prof:
        profiles.append({"args": first_prof, "template": _is_template_args(first_prof),
                         "name": _template_name(first_prof) or first_new, "new_name": first_new})
    for b, nn in blocks[1:]:
        if not b:
            continue
        profiles.append({"args": b, "template": _is_template_args(b),
                         "name": _template_name(b) or nn, "new_name": nn})
    return globals_, profiles


def _expand(profile: dict, templates: dict, seen=None) -> list:
    """Аргументы профиля с раскрытыми --import=<шаблон>."""
    seen = set(seen or ())
    out = []
    for a in profile["args"]:
        if a.startswith("--import="):
            nm = a[len("--import="):].strip()
            tpl = templates.get(nm)
            if tpl is not None and nm not in seen:
                out.extend(_expand(tpl, templates, seen | {nm}))
        else:
            out.append(a)
    return out


def _vals(eff: list, prefix: str) -> list:
    return [a[len(prefix):] for a in eff if a.startswith(prefix)]


def port_spec_matches(spec: str, port: int) -> bool:
    spec = str(spec).strip()
    neg = spec.startswith("~")
    if neg:
        spec = spec[1:]
    if spec == "*" or spec == "":
        inside = True
    else:
        inside = False
        for part in spec.split(","):
            part = part.strip()
            if not part:
                continue
            try:
                if "-" in part:
                    lo, hi = part.split("-", 1)
                    if int(lo) <= port <= int(hi):
                        inside = True
                        break
                elif int(part) == port:
                    inside = True
                    break
            except Exception:
                continue
    return (not inside) if neg else inside


def _port_covered(spec: str, port: int) -> bool:
    """Покрывает ли --wf-tcp-out=<spec> порт (без отрицаний)."""
    return port_spec_matches(spec, port)


# ------------------------- домены / ipset -------------------------

def _list_files(cache: dict, path: Path, kind: str, key: str):
    try:
        st = path.stat()
        ck = (str(path.resolve()), st.st_mtime_ns, st.st_size)
    except Exception:
        return None
    with _cache_lock:
        hit = cache.get(key)
        if hit and hit[0] == ck:
            return hit[1]
    data = None
    try:
        if kind == "domains":
            doms = set()
            for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw.strip().lower()
                if not line or line.startswith("#"):
                    continue
                line = line.lstrip("^").lstrip("*.").rstrip(".")
                if line:
                    doms.add(line)
            data = doms
        else:
            nets = []
            for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    nets.append(ipaddress.ip_network(line, strict=False))
                except Exception:
                    continue
            data = nets
    except Exception:
        data = set() if kind == "domains" else []
    with _cache_lock:
        cache[key] = (ck, data)
    return data


def _resolve_path(value: str, cwd: Path) -> Path:
    p = Path(value.strip().strip('"'))
    if not p.is_absolute():
        p = Path(cwd) / p
    return p


def domain_in_lists(host: str, inline: list, files: list, cwd: Path) -> bool:
    host = host.lower().rstrip(".")
    entries = set()
    for v in inline:
        for part in str(v).split(","):
            d = part.strip().lower().lstrip("^").lstrip("*.").rstrip(".")
            if d:
                entries.add(d)
    for fv in files:
        p = _resolve_path(fv, cwd)
        doms = _list_files(_hostlist_cache, p, "domains", str(p))
        if doms:
            entries |= doms
    for d in entries:
        if host == d or host.endswith("." + d):
            return True
    return False


def ip_in_lists(ips: list, inline: list, files: list, cwd: Path) -> bool:
    nets = []
    for v in inline:
        for part in str(v).split(","):
            part = part.strip()
            if not part:
                continue
            try:
                nets.append(ipaddress.ip_network(part, strict=False))
            except Exception:
                continue
    for fv in files:
        p = _resolve_path(fv, cwd)
        got = _list_files(_ipset_cache, p, "ips", str(p))
        if got:
            nets.extend(got)
    if not nets:
        return False
    for raw in ips or []:
        try:
            ip = ipaddress.ip_address(str(raw).strip())
        except Exception:
            continue
        for n in nets:
            if ip.version == n.version and ip in n:
                return True
    return False


# ------------------------- сопоставление профилей -------------------------

def _profile_matches(eff: list, flow: dict, cwd: Path) -> bool:
    if any(a == "--skip" for a in eff):
        return False
    # профили с фильтром по процессам не можем проверить для проб
    if any(a.startswith(("--filter-applist=", "--filter-applist-neg", "--filter-app-status=")) for a in eff):
        return False
    tcp_vals = _vals(eff, "--filter-tcp=")
    udp_vals = _vals(eff, "--filter-udp=")
    icmp_vals = _vals(eff, "--filter-icmp=")
    ipp_vals = _vals(eff, "--filter-ipp=")
    l3_vals = _vals(eff, "--filter-l3=")
    if l3_vals and "ipv4" not in ",".join(l3_vals).lower().split(","):
        return False
    if tcp_vals or udp_vals or icmp_vals or ipp_vals:
        proto = flow.get("proto")
        if proto == "tcp":
            if not tcp_vals or not all(port_spec_matches(v, int(flow["port"])) for v in tcp_vals):
                return False
        elif proto == "udp":
            if not udp_vals or not all(port_spec_matches(v, int(flow["port"])) for v in udp_vals):
                return False
        else:
            return False
    l7_vals = _vals(eff, "--filter-l7=")
    if l7_vals:
        allowed = {x.strip().lower() for v in l7_vals for x in str(v).split(",") if x.strip()}
        if not flow.get("l7") or str(flow["l7"]).lower() not in allowed:
            return False
    # исключения имеют приоритет над включениями
    exc_dom = _vals(eff, "--hostlist-exclude-domains=")
    exc_files = _vals(eff, "--hostlist-exclude=")
    host = flow.get("host")
    if (exc_dom or exc_files) and host and domain_in_lists(host, exc_dom, exc_files, cwd):
        return False
    inc_dom = _vals(eff, "--hostlist-domains=")
    inc_files = _vals(eff, "--hostlist=")
    if inc_dom or inc_files:
        if not host or not domain_in_lists(host, inc_dom, inc_files, cwd):
            return False
    exc_ip_inline = _vals(eff, "--ipset-exclude-ip=")
    exc_ip_files = _vals(eff, "--ipset-exclude=")
    ips = flow.get("ips") or []
    if (exc_ip_inline or exc_ip_files) and ips and ip_in_lists(ips, exc_ip_inline, exc_ip_files, cwd):
        return False
    inc_ip_inline = _vals(eff, "--ipset-ip=")
    inc_ip_files = _vals(eff, "--ipset=")
    if inc_ip_inline or inc_ip_files:
        if not ips or not ip_in_lists(ips, inc_ip_inline, inc_ip_files, cwd):
            return False
    return True


def extract_action(eff: list) -> list:
    return [a for a in eff if a.startswith(_ACTION_PREFIXES)]


def find_rule(profiles: list, flow: dict, cwd: Path):
    """Первый подходящий профиль (как в winws2) → (index, action_args) или None."""
    templates = {p["name"]: p for p in profiles if p.get("template") and p.get("name")}
    for i, p in enumerate(profiles):
        if p.get("template"):
            continue
        eff = _expand(p, templates)
        if not _profile_matches(eff, flow, cwd):
            continue
        action = extract_action(eff)
        if not any(a.startswith("--lua-desync=") for a in action):
            continue
        return i, action
    return None


def preamble_additions(base_globals: list, target_globals: list) -> tuple:
    """Недостающие в базе lua-init / blob из целевой стратегии."""
    have_lua = {a for a in base_globals if a.startswith("--lua-init=")}
    add_lua = []
    for a in target_globals:
        if a.startswith("--lua-init=") and a not in have_lua:
            have_lua.add(a)
            add_lua.append(a)
    have_blob = {a[len("--blob="):].split(":", 1)[0] for a in base_globals if a.startswith("--blob=")}
    add_blob = []
    for a in target_globals:
        if a.startswith("--blob="):
            nm = a[len("--blob="):].split(":", 1)[0]
            if nm not in have_blob:
                have_blob.add(nm)
                add_blob.append(a)
    return add_lua, add_blob


# ------------------------- цели и сборка -------------------------

def normalize_host(raw: str) -> str:
    """'https://Example.com/path' / 'example.com:443' / '1.2.3.4' → host без схемы/порта."""
    s = str(raw or "").strip()
    if not s:
        return ""
    s = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", s)
    s = s.split("/", 1)[0].strip()
    if s.startswith("[") and "]" in s:  # ipv6
        s = s[1:s.index("]")]
    elif s.count(":") == 1:
        s = s.split(":", 1)[0]
    return s.strip().rstrip(".").lower()


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except Exception:
        return False


def is_valid_host(host: str) -> bool:
    if not host or len(host) > 253 or " " in host:
        return False
    if is_ip(host):
        return True
    try:
        host.encode("idna").decode("ascii")
    except Exception:
        return False
    return bool(_DOMAIN_RE.match(host)) or bool(re.match(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$", host))


def resolve_host(host: str, timeout: float = 4.0) -> list:
    if is_ip(host):
        return [host]
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except Exception:
        try:
            infos = socket.getaddrinfo(host, None)
        except Exception:
            return []
    ips = []
    for inf in infos:
        try:
            ip = inf[4][0]
            if ip not in ips:
                ips.append(ip)
        except Exception:
            continue
    return ips[:8]


def make_override(base_args: list, target_args: list, host: str, ips: list, port: int = 443,
                  base_cwd: Path | None = None, target_cwd: Path | None = None,
                  target_id: str = "", target_name: str = "", family: str = "official"):
    """Собрать спецификацию per-host правила из стратегии target_args. → (spec, err)."""
    host = normalize_host(host)
    if not is_valid_host(host):
        return None, "Некорректный домен или IP-адрес"
    port = int(port or 443)
    base_cwd = Path(base_cwd or ".")
    target_cwd = Path(target_cwd or ".")
    b_glob, _b_prof = parse_config(base_args)
    t_glob, t_prof = parse_config(target_args)
    ips = list(ips or ([] if not is_ip(host) else [host]))
    domain = None if is_ip(host) else host
    flows = []

    tcp_ports = "80,443" if port == 443 else str(port)
    tcp_flow = {"proto": "tcp", "port": port, "host": domain, "ips": ips,
                "l7": "http" if port == 80 else "tls"}
    r_tcp = find_rule(t_prof, tcp_flow, target_cwd)
    # если в стратегии S для этого хоста нет ни одного подходящего профиля,
    # winws2 её просто не трогает — это эквивалентно действию pass
    tcp_action = r_tcp[1] if r_tcp else ["--lua-desync=pass"]
    flows.append({"proto": "tcp", "filter": f"--filter-tcp={tcp_ports}", "action": tcp_action,
                  "implicit_pass": r_tcp is None})

    if port == 443:
        quic_flow = {"proto": "udp", "port": 443, "host": domain, "ips": ips, "l7": "quic"}
        r_quic = find_rule(t_prof, quic_flow, target_cwd)
        flows.append({"proto": "udp", "filter": "--filter-udp=443",
                      "action": r_quic[1] if r_quic else ["--lua-desync=pass"],
                      "implicit_pass": r_quic is None})

    add_lua, add_blob = preamble_additions(b_glob, t_glob)
    spec = {
        "host": host, "port": port, "ips": ips, "is_ip": is_ip(host), "family": family,
        "strategy_id": target_id, "strategy_name": target_name,
        "flows": flows, "extra_lua": add_lua, "extra_blob": add_blob,
        "added_at": time.time(), "checked_at": None, "status": "ok", "fails": 0,
        "ttfb": None, "base_ttfb": None, "cooldown_until": 0,
    }
    return spec, ""


def _ensure_wf_port(glob: list, proto: str, port: int):
    key = "--wf-tcp-out=" if proto == "tcp" else "--wf-udp-out="
    idxs = [i for i, a in enumerate(glob) if a.startswith(key)]
    if not idxs:
        return
    for i in idxs:
        if _port_covered(glob[i][len(key):], port):
            return
    i = idxs[-1]
    glob[i] = glob[i] + f",{port}"


def _subtract_port_from_spec(spec: str, port: int) -> str:
    out = []
    for part in str(spec).split(","):
        part = part.strip()
        if not part:
            continue
        neg = part.startswith("~")
        core = part[1:] if neg else part
        if core == "*":
            out.append(part)
            continue
        try:
            if "-" in core:
                lo_s, hi_s = core.split("-", 1)
                lo, hi = int(lo_s), int(hi_s)
                if lo <= port <= hi:
                    if lo <= port - 1:
                        out.append(f"{lo}-{port - 1}")
                    if port + 1 <= hi:
                        out.append(f"{port + 1}-{hi}")
                else:
                    out.append(part)
            else:
                if int(core) != port:
                    out.append(part)
        except Exception:
            out.append(part)
    return ",".join(out)


def _windivert_filter_valid(filter_text: str, zapret_dir=None) -> bool:
    """Проверка синтаксиса фильтра WinDivert через WinDivertHelperCompileFilter (если DLL доступна).

    В языке фильтров WinDivert НЕТ оператора «not (…)»/«!(…)» (только «not <test>» без скобок),
    поэтому исключение портов пишем через Де Моргана: «and (udp.DstPort != P and udp.SrcPort != P …)».
    """
    cands = []
    if zapret_dir:
        cands.append(Path(zapret_dir) / "exe" / "WinDivert.dll")
    here = Path(__file__).resolve().parent
    cands += [here / "runtime" / "zapret" / "exe" / "WinDivert.dll"]
    for dll_path in cands:
        if not dll_path.is_file():
            continue
        try:
            import ctypes
            dll = ctypes.WinDLL(str(dll_path))
            fn = dll.WinDivertHelperCompileFilter
            fn.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint,
                           ctypes.POINTER(ctypes.c_char_p), ctypes.POINTER(ctypes.c_uint)]
            fn.restype = ctypes.c_int
            buf = ctypes.create_string_buffer(65536)
            err = ctypes.c_char_p()
            pos = ctypes.c_uint(0)
            ok = fn(filter_text.encode("utf-8", "replace"), 0, buf, 65536, ctypes.byref(err), ctypes.byref(pos))
            return bool(ok)
        except Exception:
            return True  # не смогли проверить — не мешаем
    return True


def _exclude_ports_from_raw_parts(args: list, ports: list, cwd=None, out_dir=None) -> list:
    """Переписать файлы --wf-raw-part/--wf-raw, где есть UDP-условия, добавив исключение портов VPN.

    winws2 объединяет --wf-raw-part с --wf-udp-out/--wf-udp-in через ИЛИ, поэтому одного
    исключения портов из --wf-udp-* недостаточно: raw-части (discord 50000-65535,
    games_udp 20000-65535, stun, quic) снова захватывали бы пакеты VPN-туннеля.
    В WinDivert нет «not (…)», поэтому добавляем «and (udp.DstPort != P and udp.SrcPort != P …)»
    и проверяем итоговый фильтр через WinDivertHelperCompileFilter.
    """
    if not ports or out_dir is None:
        return args
    out_dir = Path(out_dir)
    base = Path(cwd) if cwd else Path(".")
    not_expr = " and ".join(f"udp.DstPort != {p} and udp.SrcPort != {p}" for p in ports)
    cache = {}
    res = []
    for raw in args:
        a = unquote(raw)
        m = re.match(r"^(--wf-raw-part|--wf-raw)=@(.+)$", a)
        if not m:
            res.append(raw)
            continue
        fname = m.group(2).strip().strip("'\"")
        p = Path(fname)
        if not p.is_absolute():
            p = base / p
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            res.append(raw)
            continue
        if "udp." not in text.lower():
            res.append(raw)
            continue
        key = str(p.resolve())
        if key not in cache:
            try:
                out_dir.mkdir(parents=True, exist_ok=True)
                wrapped = "(\n" + text.strip() + "\n) and (" + not_expr + ")\n"
                if not _windivert_filter_valid(wrapped, cwd):
                    cache[key] = "?"
                else:
                    h = hashlib.sha1((key + "|" + ",".join(map(str, ports)) + "|" + wrapped).encode("utf-8", "replace")).hexdigest()[:10]
                    dst = out_dir / f"rawpart_{p.stem}_{h}.txt"
                    dst.write_text(wrapped, encoding="utf-8", newline="\n")
                    cache[key] = dst.resolve().as_posix()
            except Exception:
                cache[key] = "?"
        if cache[key] == "?":
            res.append(raw)
        else:
            res.append(f"{m.group(1)}=@{cache[key]}")
    return res


def exclude_udp_ports(args: list, ports, cwd=None, out_dir=None) -> list:
    """Убрать UDP-порты (endpoint'ы WARP/Amnezia) из глобальных фильтров WinDivert.

    Чистим --wf-udp-out/--wf-udp-in и (если известны cwd/out_dir) файлы --wf-raw-part:
    WinDivert тогда вообще не перехватывает пакеты VPN-туннеля, и перезапуски winws2
    (автоподбор, смена стратегий) не рвут WARP/Amnezia.
    """
    ports = sorted({int(p) for p in (ports or []) if str(p).strip().isdigit() and 0 < int(p) < 65536})
    out = []
    for raw in args:
        a = unquote(raw)
        if ports:
            for key in ("--wf-udp-out=", "--wf-udp-in="):
                if a.startswith(key):
                    spec = a[len(key):]
                    if not spec.startswith("~"):
                        for p in ports:
                            spec = _subtract_port_from_spec(spec, p)
                        a = key + spec
                    break
        out.append(a)
    if ports:
        out = _exclude_ports_from_raw_parts(out, ports, cwd=cwd, out_dir=out_dir)
    return out


def compose_config(base_args: list, overrides: list) -> list:
    """Базовый конфиг (список аргументов) + per-host профили → новый список аргументов."""
    base_args = [unquote(a) for a in base_args]
    ovs = [o for o in (overrides or []) if o and o.get("flows")]
    if not ovs:
        return base_args
    b_glob, b_prof = parse_config(base_args)
    out = list(b_glob)
    seen_lua = {a for a in out if a.startswith("--lua-init=")}
    seen_blob = {a[len("--blob="):].split(":", 1)[0] for a in out if a.startswith("--blob=")}
    add_lua, add_blob = [], []
    for o in ovs:
        for a in o.get("extra_lua") or []:
            if a not in seen_lua:
                seen_lua.add(a)
                add_lua.append(a)
        for a in o.get("extra_blob") or []:
            nm = a[len("--blob="):].split(":", 1)[0] if a.startswith("--blob=") else ""
            if nm and nm not in seen_blob:
                seen_blob.add(nm)
                add_blob.append(a)
        port = int(o.get("port") or 443)
        for fl in o["flows"]:
            _ensure_wf_port(out, fl["proto"], port)

    def insert_after(prefixes, lines):
        if not lines:
            return
        last = -1
        for i, a in enumerate(out):
            if a.startswith(prefixes):
                last = i
        if last >= 0:
            out[last + 1:last + 1] = lines
        else:
            out.extend(lines)

    insert_after(("--lua-init=",), add_lua)
    insert_after(("--blob=",), add_blob)

    # per-host профили идут ПЕРЕД профилями базового пресета (первый подходящий побеждает)
    for o in ovs:
        host = o["host"]
        ips = o.get("ips") or ([host] if is_ip(host) else [])
        selector = [f"--ipset-ip={','.join(ips)}"] if is_ip(host) else [f"--hostlist-domains={host}"]
        for fl in o["flows"]:
            out.append("--new")
            out.append(f"--name=ZapTune Orch: {host} ({fl['proto']})")
            out.append(fl["filter"])
            out.extend(selector)
            out.extend(fl.get("action") or [])
    for p in b_prof:
        if p.get("new_name") and not p.get("template"):
            out.append(f"--new={p['new_name']}")
        else:
            out.append("--new")
        out.extend(p["args"])
    return out
