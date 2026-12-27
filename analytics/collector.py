# -*- coding: utf-8 -*-
"""ZapTune: коллектор анонимной аналитики (stdlib-only, без зависимостей).

Принимает POST /collect от ZapTune (JSON schema 1: install_id, app_version, events[]),
складывает события в SQLite и отдаёт сводный отчёт GET /report (текст или ?format=json).

Запуск:
    python collector.py --host 0.0.0.0 --port 8787 --db zaptune_analytics.db --token SECRET

Доступ к /report защищён токеном: /report?token=SECRET (если --token задан).
Для HTTPS поставьте впереди nginx/caddy с сертификатом и проксируйте на этот порт.

Примеры запросов к отчёту:
    curl "https://analytics.example.org/report?token=SECRET"
    curl "https://analytics.example.org/report?token=SECRET&format=json"
"""
from __future__ import annotations

import argparse
import collections
import json
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

DB_LOCK = threading.Lock()
MAX_BODY = 2 * 1024 * 1024
MAX_EVENTS_PER_PACKET = 500


def db_connect(path: str) -> sqlite3.Connection:
    con = sqlite3.connect(path, check_same_thread=False)
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("""CREATE TABLE IF NOT EXISTS events (
        id TEXT PRIMARY KEY,
        install_id TEXT NOT NULL,
        ts REAL NOT NULL,
        received REAL NOT NULL,
        app_version TEXT,
        name TEXT NOT NULL,
        props TEXT NOT NULL
    )""")
    con.execute("CREATE INDEX IF NOT EXISTS idx_events_name ON events(name)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_events_install ON events(install_id)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts)")
    con.execute("""CREATE TABLE IF NOT EXISTS installs (
        install_id TEXT PRIMARY KEY,
        first_seen REAL NOT NULL,
        last_seen REAL NOT NULL,
        last_version TEXT,
        os TEXT,
        arch TEXT,
        events INTEGER DEFAULT 0
    )""")
    con.commit()
    return con


def ingest(con: sqlite3.Connection, payload: dict) -> tuple:
    if not isinstance(payload, dict) or payload.get("schema") != 1:
        return 0, "unsupported schema"
    install_id = str(payload.get("install_id") or "").strip()
    events = payload.get("events")
    if not install_id or len(install_id) > 64 or not isinstance(events, list):
        return 0, "bad payload"
    now = time.time()
    app_version = str(payload.get("app_version") or "")[:40]
    accepted = 0
    os_name, arch = "", ""
    with DB_LOCK:
        for ev in events[:MAX_EVENTS_PER_PACKET]:
            if not isinstance(ev, dict):
                continue
            eid = str(ev.get("id") or "")[:64]
            name = str(ev.get("name") or "")[:60]
            if not eid or not name:
                continue
            props = ev.get("props") if isinstance(ev.get("props"), dict) else {}
            try:
                ts = float(ev.get("ts") or now)
            except Exception:
                ts = now
            if not os_name:
                os_name = str(props.get("os") or "")[:80]
                arch = str(props.get("arch") or "")[:20]
            cur = con.execute(
                "INSERT OR IGNORE INTO events(id, install_id, ts, received, app_version, name, props) "
                "VALUES (?,?,?,?,?,?,?)",
                (eid, install_id, ts, now, str(props.get("app_version") or app_version)[:40], name,
                 json.dumps(props, ensure_ascii=False, separators=(",", ":"))[:8000]),
            )
            accepted += cur.rowcount or 0
        con.execute(
            "INSERT INTO installs(install_id, first_seen, last_seen, last_version, os, arch, events) "
            "VALUES (?,?,?,?,?,?,?) ON CONFLICT(install_id) DO UPDATE SET "
            "last_seen=excluded.last_seen, last_version=COALESCE(NULLIF(excluded.last_version,''), installs.last_version), "
            "os=COALESCE(NULLIF(excluded.os,''), installs.os), arch=COALESCE(NULLIF(excluded.arch,''), installs.arch), "
            "events=installs.events + excluded.events",
            (install_id, now, now, app_version, os_name, arch, accepted),
        )
        con.commit()
    return accepted, ""


def build_report(con: sqlite3.Connection, days: int = 14) -> dict:
    now = time.time()
    since = now - days * 86400
    with DB_LOCK:
        total_installs = con.execute("SELECT COUNT(*) FROM installs").fetchone()[0]
        active_installs = con.execute("SELECT COUNT(DISTINCT install_id) FROM events WHERE ts >= ?",
                                      (since,)).fetchone()[0]
        total_events = con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        versions = con.execute("SELECT last_version, COUNT(*) FROM installs GROUP BY last_version ORDER BY 2 DESC"
                               ).fetchall()
        oses = con.execute("SELECT os, COUNT(*) FROM installs WHERE os<>'' GROUP BY os ORDER BY 2 DESC LIMIT 12").fetchall()
        names = collections.Counter()
        engines = collections.Counter()
        applied = collections.Counter()
        apply_reasons = collections.Counter()
        failed_probes = collections.Counter()
        failed_probes_blocked = collections.Counter()
        tuning_best = collections.Counter()
        tuning_applied = collections.Counter()
        tuning_runs = 0
        tuning_cancelled = 0
        tuning_done = 0
        degrade = 0
        burst_requeues = 0
        update_targets = collections.Counter()
        dns = collections.Counter()
        for name, props_s in con.execute("SELECT name, props FROM events WHERE ts >= ?", (since,)):
            names[name] += 1
            try:
                p = json.loads(props_s)
            except Exception:
                continue
            if name == "app_start":
                engines[str(p.get("engine_mode") or "?")] += 1
            elif name == "strategy_applied":
                applied[str(p.get("id") or "?")] += 1
                apply_reasons[str(p.get("reason") or "?")] += 1
                engines[str(p.get("engine_mode") or "?")] += 1
            elif name == "tuning_finished":
                tuning_runs += 1
                if p.get("cancelled"):
                    tuning_cancelled += 1
                else:
                    tuning_done += 1
                if p.get("best_id"):
                    tuning_best[str(p.get("best_id"))] += 1
                if p.get("applied_id"):
                    tuning_applied[str(p.get("applied_id"))] += 1
                try:
                    burst_requeues += int(p.get("burst_requeues") or 0)
                except Exception:
                    pass
            elif name == "monitor_degraded":
                degrade += 1
                for pid in (p.get("failed_ids") or [])[:20]:
                    failed_probes[str(pid)] += 1
                    if pid in ("youtube", "ytimg", "yt_video", "googlevideo", "discord", "discord_api",
                               "discord_ws", "roblox", "roblox_assets", "rbx_h3", "rbx_cf", "instagram", "x"):
                        failed_probes_blocked[str(pid)] += 1
            elif name == "update_started":
                update_targets[str(p.get("to") or "?")] += 1
            elif name == "dns_applied":
                dns[f"{p.get('provider') or '?'}{' (DoH)' if p.get('encrypted') else ''}"] += 1
        recent = con.execute("SELECT name, COUNT(*) FROM events WHERE ts >= ? GROUP BY name ORDER BY 2 DESC",
                             (now - 86400,)).fetchall()
    def top(c, n=15):
        return [{"key": k, "count": v} for k, v in c.most_common(n)]
    return {
        "generated_at": now,
        "window_days": days,
        "installs_total": total_installs,
        "installs_active": active_installs,
        "events_total": total_events,
        "versions": [{"version": v or "?", "installs": n} for v, n in versions],
        "os": [{"os": o, "installs": n} for o, n in oses],
        "event_counts": dict(names.most_common()),
        "events_24h": dict(recent),
        "engines": top(engines),
        "applied_strategies": top(applied, 20),
        "apply_reasons": dict(apply_reasons.most_common()),
        "failed_probes": top(failed_probes),
        "failed_blocked_probes": top(failed_probes_blocked),
        "tuning": {"runs": tuning_runs, "completed": tuning_done, "cancelled": tuning_cancelled,
                   "burst_requeues": burst_requeues, "best": top(tuning_best), "applied": top(tuning_applied)},
        "monitor_degradations": degrade,
        "update_targets": dict(update_targets.most_common()),
        "dns": dict(dns.most_common()),
    }


def report_text(r: dict) -> str:
    L = []
    L.append(f"ZapTune analytics report — {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r['generated_at']))}")
    L.append(f"window: {r['window_days']} days | installs total: {r['installs_total']} | active: {r['installs_active']} | events: {r['events_total']}")
    L.append("")
    L.append("Versions:")
    for x in r["versions"]:
        L.append(f"  {x['version']:14} {x['installs']}")
    L.append("OS: " + ", ".join(f"{x['os']} ({x['installs']})" for x in r["os"]))
    L.append("Engines (applied): " + ", ".join(f"{x['key']} ({x['count']})" for x in r["engines"]))
    L.append("Events: " + ", ".join(f"{k}={v}" for k, v in r["event_counts"].items()))
    L.append("Events 24h: " + ", ".join(f"{k}={v}" for k, v in r["events_24h"].items()))
    L.append("")
    L.append("Top applied strategies:")
    for x in r["applied_strategies"]:
        L.append(f"  {x['count']:6}  {x['key']}")
    L.append("Apply reasons: " + ", ".join(f"{k}={v}" for k, v in r["apply_reasons"].items()))
    L.append("")
    L.append("Failed probes (top):")
    for x in r["failed_probes"]:
        L.append(f"  {x['count']:6}  {x['key']}")
    t = r["tuning"]
    L.append("")
    L.append(f"Auto-tuning: runs={t['runs']} completed={t['completed']} cancelled={t['cancelled']} burst_requeues={t['burst_requeues']}")
    L.append("  best: " + ", ".join(f"{x['key']} ({x['count']})" for x in t["best"][:10]))
    L.append("  applied after: " + ", ".join(f"{x['key']} ({x['count']})" for x in t["applied"][:10]))
    L.append(f"Monitor degradations: {r['monitor_degradations']} | updates: {r['update_targets']} | dns: {r['dns']}")
    return "\n".join(L) + "\n"


def make_handler(con: sqlite3.Connection, token: str):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ZapTuneAnalytics/1.0"

        def log_message(self, fmt, *args):
            return  # не спамим в stdout

        def _send(self, code: int, body: bytes, ctype: str = "text/plain; charset=utf-8"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except Exception:
                pass

        def do_GET(self):
            u = urlsplit(self.path)
            q = parse_qs(u.query)
            if u.path == "/health":
                self._send(200, b"ok")
                return
            if u.path not in ("/", "/report"):
                self._send(404, b"not found")
                return
            if u.path == "/":
                self._send(200, b"ZapTune analytics collector. POST /collect, GET /report?token=...\n")
                return
            if token and (q.get("token") or [""])[0] != token:
                self._send(403, b"forbidden")
                return
            try:
                days = max(1, min(365, int((q.get("days") or ["14"])[0])))
            except Exception:
                days = 14
            rep = build_report(con, days)
            if (q.get("format") or [""])[0] == "json":
                self._send(200, json.dumps(rep, ensure_ascii=False, indent=1).encode("utf-8"),
                           "application/json; charset=utf-8")
            else:
                self._send(200, report_text(rep).encode("utf-8"))

        def do_POST(self):
            u = urlsplit(self.path)
            if u.path != "/collect":
                self._send(404, b"not found")
                return
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except Exception:
                n = 0
            if n <= 0 or n > MAX_BODY:
                self._send(413, b"payload too large")
                return
            raw = self.rfile.read(n)
            try:
                payload = json.loads(raw.decode("utf-8"))
            except Exception:
                self._send(400, b"bad json")
                return
            try:
                accepted, err = ingest(con, payload)
            except Exception as e:  # noqa: BLE001
                self._send(500, json.dumps({"ok": False, "error": str(e)[:100]}).encode("utf-8"),
                           "application/json")
                return
            if err:
                self._send(400, json.dumps({"ok": False, "error": err}).encode("utf-8"), "application/json")
            else:
                self._send(200, json.dumps({"ok": True, "accepted": accepted}).encode("utf-8"), "application/json")
    return Handler


def main():
    ap = argparse.ArgumentParser(description="ZapTune analytics collector")
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--db", default="zaptune_analytics.db")
    ap.add_argument("--token", default="")
    args = ap.parse_args()
    con = db_connect(args.db)
    srv = ThreadingHTTPServer((args.host, args.port), make_handler(con, args.token))
    print(f"ZapTune analytics collector on http://{args.host}:{args.port} db={args.db} token={'yes' if args.token else 'no'}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
