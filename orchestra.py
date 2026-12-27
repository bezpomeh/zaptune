# -*- coding: utf-8 -*-
"""ZapTune: официальный оркестратор Zapret (orchestra runtime) с исправлениями.

Берём официальный runtime-конфиг оркестратора (runtime/orchestra/orchestra.runtime.txt —
10 протокольных профилей: tls, http, quic, discord, wireguard, mtproto, dns, stun, unknown,
tcp_other; внутри профилей — десятки стратегий с тегами strategy=/stier= и встроенная
в winws2.exe функция orchestra), переписываем пути на папку ZapTune и вносим исправления:

  * Roblox — БЕЗ десинка (pass) и вне обучения оркестратора (whitelist): Roblox Player качает
    скины/GUI/ассеты с fts.rbxcdn.com по HTTP/3 (QUIC, UDP 443) и HTTPS; десинк/перезапуски
    рвут эти загрузки (в логах Roblox: ngtcp2 ERR_DRAINING, таймауты 60 с) и часть скинов
    остаётся серой. В РФ Roblox сейчас не блокируется, поэтому пропускаем как есть;
  * Discord (TCP/HTTPS: discord.com, gateway.discord.gg, discordapp.net, discordcdn.com и др.) —
    вместо перебора стратегий оркестратора фиксированное проверенное правило из пресета
    «by tryapochka v3»: hostfakesplit с host=ozon.ru, tcp_ts=-1000, tcp_md5, repeats=4.
    Стратегии оркестратора вида hostfakesplit с tcp_ts=-600000 давали в Discord
    ECONNRESET / EPROTO («The TLS handshake failed»);
  * голос Discord / STUN (STUN binding и discord_ip_discovery) — вместо перебора стратегий
    фиксированное правило из того же рабочего пресета: fake blobs stun_pat, repeats=4,
    первые 8 пакетов. Официальный оркестратор «назначал рабочими» стратегии для discord,
    из-за которых в звонке пинг сначала нормальный, потом 2000 мс и звук пропадает;
  * прочий неизвестный UDP (unknown) — pass: не десинкаем игровой/голосовой UDP вслепую;
  * UDP-порты endpoint'а активного WARP/Amnezia-туннеля исключаются из фильтров WinDivert
    (--wf-udp-out/--wf-udp-in и --wf-raw-part), чтобы перехват winws2 не рвал VPN.

Файл-шаблон и данные (whitelist, hints.tsv, skip-pass.txt ...) лежат в runtime/orchestra.
"""
from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

ORCHESTRA_DIR = "orchestra"
# профили официального оркестратора, которые заменяются фиксированными правилами ZapTune
DROP_KEYS = ("discord", "stun")
# профили, в которых перебор стратегий отключается (действие pass)
PASS_KEYS = ("unknown",)
DATA_FILES = ("whitelist.txt", "hints.tsv", "hints.json", "skip-pass.txt", "site_apps.json",
              "closed-ips.txt", "redirects.json")

# Roblox: пропускаем как есть (pass) — и TCP, и UDP (QUIC initial по SNI + ipset Roblox).
# Ставятся ПЕРЕД профилями оркестратора: в winws2 применяется первый подходящий профиль.
# Раньше здесь был hostfakesplit + fake stun_pat x10 на UDP — это ломало HTTP/3 загрузку
# ассетов Roblox (серые скины/GUI). Плейсхолдеры {roblox_list} и {roblox_ipset} заменяются
# в generate() на абсолютные пути lists/roblox.txt и lists/ipset-roblox.txt.
ROBLOX_PROFILES = """--new
--name=ZapTune_Roblox_TCP
--filter-tcp=80,443-65535
--hostlist={roblox_list}
--lua-desync=pass
--new
--name=ZapTune_Roblox_QUIC
--filter-udp=443
--hostlist={roblox_list}
--payload=quic_initial
--lua-desync=pass
--new
--name=ZapTune_Roblox_UDP
--filter-udp=443-65535
--ipset={roblox_ipset}
--lua-desync=pass"""

# Discord TCP/HTTPS: фиксированное проверенное правило из «by tryapochka v3» (hostfakesplit
# с host=ozon.ru, tcp_ts=-1000, tcp_md5, repeats=4) — вместо обучения оркестратора, чьи
# стратегии (stock_missing_199_tcp_16 и др.) рвали TLS-рукопожатия Discord (ECONNRESET/EPROTO).
# {discord_list} заменяется в generate() на абсолютный путь lists/discord.txt.
DISCORD_PROFILE = """--new
--name=ZapTune_Discord_TLS
--filter-tcp=80,443,1080,2053,2083,2087,2096,8443
--hostlist={discord_list}
--out-range=-d10
--payload=tls_client_hello
--lua-desync=hostfakesplit:host=ozon.ru:tcp_ts=-1000:tcp_md5:repeats=4"""

# Голос Discord и STUN: рабочее правило из «by tryapochka v3 (optimized)» —
# только STUN / discord_ip_discovery, fake stun_pat x4, первые 8 пакетов; без перебора стратегий.
VOICE_PROFILE = """--new
--name=ZapTune_Voice_STUN_Discord
--filter-l7=stun,discord
--out-range=-n8
--payload=stun,discord_ip_discovery
--lua-desync=fake:blob=stun_pat:repeats=4"""

_PROFILE_START = ("--filter-", "--hostlist", "--ipset", "--in-range=", "--out-range=", "--lua-desync=")


def template_dir(app_dir: Path, resource_dir: Path) -> Path | None:
    for d in (app_dir / "runtime" / ORCHESTRA_DIR, resource_dir / "runtime" / ORCHESTRA_DIR):
        if (d / "orchestra.runtime.txt").is_file():
            return d
    return None


def _engine_path(path: Path) -> str:
    """Путь для @-конфига winws2: абсолютный, с прямыми слэшами; если в пути есть пробелы —
    8.3-имя Windows (без пробелов), чтобы значение не приходилось запирать в двойные кавычки
    (внутри них одинарные кавычки значения остались бы в аргументе и сломали разбор
    --lua-desync=orchestra; одинарные кавычки winws2 снимает сам, сохраняя «\\:»)."""
    p = Path(path).resolve()
    s = str(p)
    if any(ch.isspace() for ch in s) and os.name == "nt":
        try:
            import ctypes
            buf = ctypes.create_unicode_buffer(32768)
            n = ctypes.windll.kernel32.GetShortPathNameW(s, buf, 32768)
            if 0 < n < 32768:
                s = buf.value
        except Exception:
            pass
    return s.replace("\\", "/")


def _esc(path: Path) -> str:
    """Значение аргумента orchestra: прямые слэши, двоеточие диска экранировано (C\\\\:/...)."""
    return _engine_path(path).replace(":", "\\:")


def _args_word(line: str) -> str:
    """Как winws2 (winnative/args.c, в стиле cygwin) разбирает строку @-конфига на слово:
    одинарные кавычки снимаются и делают всё внутри буквальным (backslash сохраняется),
    двойные группируют слово, но то, что внутри них (включая одинарные кавычки), остаётся в аргументе."""
    out, i, n = [], 0, len(line)
    in_s = in_d = False
    while i < n:
        ch = line[i]
        if in_s:
            if ch == "'":
                in_s = False
            else:
                out.append(ch)
            i += 1
            continue
        if in_d:
            if ch == '"':
                in_d = False
                i += 1
                continue
            if ch == "\\" and i + 1 < n and line[i + 1] in '"\\$`':
                out.append(line[i + 1])
                i += 2
                continue
            out.append(ch)
            i += 1
            continue
        if ch == "'":
            in_s = True
        elif ch == '"':
            in_d = True
        elif ch == "\\" and i + 1 < n:
            out.append(line[i + 1])
            i += 1
        elif ch.isspace():
            break
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _split_lua_value(value: str) -> list:
    """Значение --lua-desync=... как его делит движок (parse_lua_call): «:» — разделитель, «\\:» — литерал."""
    parts, cur, i, n = [], [], 0, len(value)
    while i < n:
        ch = value[i]
        if ch == "\\" and i + 1 < n:
            cur.append(value[i + 1])
            i += 2
            continue
        if ch == ":":
            parts.append("".join(cur))
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur))
    return parts


_PATH_KEYS = ("events", "db", "home_ipset", "closed_ips", "hints", "skip_pass")


def validate_structure(args: list) -> str:
    """Структурная проверка @-конфига winws2: каждый профиль (секция между «--new») обязан иметь
    фильтр «--filter-…». Первая секция — это глобальные опции вместе с ПЕРВЫМ профилем; профиль
    без фильтра winws2 считает пустым и предупреждает «Everything after this profile is unreachable»
    (обход при этом не работает). → "" или описание ошибки."""
    blocks, cur = [], []
    for a in args:
        if a.strip() == "--new":
            blocks.append(cur)
            cur = []
        else:
            cur.append(a)
    blocks.append(cur)
    if not blocks:
        return "пустой конфиг"
    for i, b in enumerate(blocks):
        if not any(x.startswith("--filter-") for x in b):
            return f"профиль {i + 1} без фильтра (--filter-…): winws2 сделал бы его пустым и всё после него недоступным"
    return ""


def validate_args(args: list) -> str:
    """Проверка строк orchestra после разбора @-конфига как в winws2. → "" или описание ошибки."""
    for line in args:
        word = _args_word(_cmd_line(line))
        if not word.startswith("--lua-desync=orchestra:"):
            continue
        parts = _split_lua_value(word[len("--lua-desync="):])
        if not parts or parts[0] != "orchestra":
            return f"странное имя функции: {parts[:1]!r}"
        for p in parts[1:]:
            if "=" not in p:
                return f"аргумент без '=': {p[:80]!r}"
            k, v = p.split("=", 1)
            if "'" in v or '"' in v:
                return f"кавычки остались в {k}={v[:90]!r}"
            if k in _PATH_KEYS:
                if not (len(v) > 3 and v[0].isalpha() and v[1] == ":" and v[2] == "/"):
                    return f"не абсолютный путь {k}={v[:90]!r}"
                check = Path(v) if k == "home_ipset" else Path(v).parent
                if not check.exists():
                    return f"путь не найден ({k}): {v}"
    return ""


def _extract_key(block: list) -> str:
    for line in block:
        m = re.search(r"--lua-desync=orchestra:[^\n]*?key=([a-z_]+)", line)
        if m:
            return m.group(1)
    return ""


_INLINE_SPLIT_RE = re.compile(r"(?<=\S)\s+(?=--)")


def _expand_args(args: list) -> list:
    """Строки вида «--lua-desync=... --lua-desync=...» (несколько опций в одной строке шаблона) —
    в отдельные аргументы: winws2 всё равно делит @-конфиг на слова по пробелам, а по одному
    аргументу на строку не требуют кавычек и надёжнее разбираются."""
    out = []
    for a in args:
        if a and "--" in a and any(ch.isspace() for ch in a):
            parts = [p for p in _INLINE_SPLIT_RE.split(a.strip()) if p]
            if len(parts) > 1:
                out.extend(parts)
                continue
        out.append(a)
    return out


def _cmd_line(arg: str) -> str:
    """Строка @-конфига winws2 (аргументы с пробелами — в двойные кавычки; для путей с пробелами
    используются 8.3-имена, так что кавычки нужны только как крайняя мера)."""
    if not arg or not any(ch.isspace() for ch in arg):
        return arg
    if arg[0] == '"' and arg[-1] == '"':
        return arg
    inner = arg.replace('"', '\\"').replace("$", "\\$").replace("`", "\\`")
    return '"' + inner + '"'


def ensure_data_files(tpl_dir: Path, work_dir: Path):
    work_dir.mkdir(parents=True, exist_ok=True)
    for name in DATA_FILES:
        src = tpl_dir / name
        dst = work_dir / name
        if not dst.is_file():
            if src.is_file():
                shutil.copy2(src, dst)
            elif name == "whitelist.txt":
                dst.write_text("# Orchestra whitelist\n127.0.0.1\nlocalhost\n", encoding="utf-8")


def _extend_whitelist(wl_path: Path, lists: list):
    """Дописать в whitelist оркестратора домены из наших списков (Discord, Roblox), чтобы
    оркестратор не обучался на них (их обрабатывают фиксированные профили выше)."""
    try:
        cur = wl_path.read_text(encoding="utf-8", errors="replace")
    except Exception:
        cur = ""
    have = {l.strip().lower() for l in cur.splitlines() if l.strip()}
    add = []
    for lp in lists:
        try:
            for l in Path(lp).read_text(encoding="utf-8", errors="replace").splitlines():
                d = l.strip().lower()
                if d and not d.startswith("#") and d not in have and not any(ch.isspace() for ch in d):
                    have.add(d)
                    add.append(d)
        except Exception:
            continue
    if add:
        marker = "# ZapTune: Discord и Roblox — фиксированные правила выше, оркестратор не трогает"
        block = (marker + "\n" + "\n".join(add)) if marker not in cur else "\n".join(add)
        try:
            wl_path.write_text(cur.rstrip("\n") + "\n" + block + "\n", encoding="utf-8", newline="\n")
        except Exception:
            pass


def generate(tpl_dir: Path, work_dir: Path, zapret_dir: Path, exclude_udp_ports=None) -> tuple:
    """Сгенерировать orchestra.runtime.txt для ZapTune. → (Path | None, error)."""
    tpl = Path(tpl_dir) / "orchestra.runtime.txt"
    if not tpl.is_file():
        return None, "не найден шаблон orchestra.runtime.txt"
    work_dir = Path(work_dir)
    ensure_data_files(Path(tpl_dir), work_dir)
    _extend_whitelist(work_dir / "whitelist.txt", [Path(zapret_dir) / "lists" / "discord.txt",
                                                  Path(zapret_dir) / "lists" / "roblox.txt"])
    work_plain = _engine_path(work_dir)
    zap_plain = _engine_path(Path(zapret_dir))
    zap_esc = zap_plain.replace(":", "\\:")
    whitelist = work_plain + "/whitelist.txt"
    text = tpl.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")

    # 1) пути официального C:\Zapret\Dev → наши. В аргументах orchestra двоеточие диска обязано быть
    # экранировано (C\:/...): движок делит --lua-desync по двоеточию, «\:» — литерал. Раньше путь
    # home_ipset подставлялся без экранирования (home_ipset='C:/...') — winws2 падал с
    # «invalid lua function call : orchestra:key=tls:...».
    text = text.replace("C\\:/Zapret/Dev/user/orchestra", _esc(work_dir))
    text = text.replace("C\\:/Zapret/Dev/lists/", zap_esc + "/lists/")
    text = text.replace("C\\:/Zapret/Dev", zap_esc)
    text = text.replace("C:/Zapret/Dev", zap_plain)
    text = text.replace("user/lua/whitelist.txt", whitelist)

    # 2) делим на общий блок (глобальные опции) и профили
    blocks, cur = [], []
    for line in text.split("\n"):
        if line.strip() == "--new":
            blocks.append(cur)
            cur = []
        else:
            cur.append(line)
    blocks.append(cur)
    first = blocks[0]
    idx = next((i for i, l in enumerate(first)
                if l.strip().startswith(_PROFILE_START)), len(first))
    head = first[:idx]
    profiles = ([first[idx:]] if idx < len(first) else []) + [b for b in blocks[1:]]

    out = list(head)
    # 3) фиксированные исправленные профили — первыми (первый подходящий профиль побеждает).
    # ВАЖНО: первый профиль в @-конфиге winws2 — это секция глобальных опций до первого «--new».
    # Если между глобальными опциями и первым профилем поставить «--new», winws2 увидит профиль
    # с пустым фильтром («Profile 1 (noname) has empty filter. Everything after this profile is
    # unreachable») и обход перестанет работать. Поэтому Roblox TCP идёт сразу после глобальных
    # строк, без ведущего «--new».
    lists_abs = zap_plain.rstrip("/") + "/lists"
    roblox_txt = ROBLOX_PROFILES.format(roblox_list=lists_abs + "/roblox.txt",
                                        roblox_ipset=lists_abs + "/ipset-roblox.txt")
    roblox = roblox_txt.split("\n")
    while roblox and roblox[0].strip() == "--new":
        roblox.pop(0)
    out.extend(roblox)
    discord_txt = DISCORD_PROFILE.format(discord_list=lists_abs + "/discord.txt")
    discord = discord_txt.split("\n")
    while discord and discord[0].strip() == "--new":
        discord.pop(0)
    out.append("--new")
    out.extend(discord)
    voice = VOICE_PROFILE.split("\n")
    if not voice or voice[0].strip() != "--new":
        voice.insert(0, "--new")
    out.extend(voice)
    for b in profiles:
        key = _extract_key(b)
        if key in DROP_KEYS:
            continue  # заменён фиксированным VOICE_PROFILE
        if key in PASS_KEYS:
            kept = [l for l in b if l.strip() and not l.strip().startswith("--lua-desync=")]
            kept.append("--lua-desync=pass")
            out.append("--new")
            out.extend(kept)
        else:
            out.append("--new")
            out.extend([l for l in b if l is not None])

    args = [l for l in out if l is not None and (l == "" or l.strip() != "")]
    args = [l for l in args if l.strip()]
    # 4) убираем UDP-порты VPN-endpoint'а из фильтров WinDivert (включая --wf-raw-part)
    if exclude_udp_ports:
        try:
            import orch as _orch
            args = _orch.exclude_udp_ports(args, exclude_udp_ports, cwd=zapret_dir, out_dir=work_dir)
        except Exception:
            pass
    args = _expand_args(args)
    err = validate_structure(args) or validate_args(args)
    if err:
        return None, "ошибка конфига оркестратора: " + err
    cfg = work_dir / "orchestra.runtime.txt"
    cfg.write_text("\n".join(_cmd_line(a) for a in args) + "\n", encoding="utf-8", newline="\n")
    return cfg, ""
