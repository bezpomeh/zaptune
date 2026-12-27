# -*- coding: utf-8 -*-
"""Забрать анонимную статистику ZapTune из MQTT-приёмника и обновить отчёт в репозитории.

Запускается в GitHub Actions (.github/workflows/analytics-collect.yml) по расписанию:
  * подключается к публичному MQTT-брокеру (TLS), подписывается на topic_base/#;
  * собирает retained-сообщения (пакеты событий от ZapTune, schema 1) в течение окна ожидания;
  * дописывает новые события (дедупликация по id) в analytics/data/events.jsonl;
  * пересобирает analytics/data/report.txt и report.json;
  * очищает обработанные retained-сообщения (публикует пустой retained payload).

Запуск вручную:
  python analytics/collect_mqtt.py --out analytics/data/events.jsonl --report-dir analytics/data
Переменные: MQTT_HOST, MQTT_PORT, MQTT_TOPIC_BASE, MQTT_WAIT (сек).
"""
from __future__ import annotations

import argparse
import collections
import json
import os
import time
import uuid
from pathlib import Path

DEFAULT_HOST = os.environ.get("MQTT_HOST", "broker.hivemq.com")
DEFAULT_PORT = int(os.environ.get("MQTT_PORT", "8883") or 8883)
DEFAULT_TOPIC = os.environ.get("MQTT_TOPIC_BASE", "zaptune/analytics/k7m2x9q4v1").rstrip("/")


def collect_mqtt(host: str, port: int, topic_base: str, wait: float = 18.0) -> tuple:
    """Собрать retained-сообщения. → (list of (topic, payload_bytes), cleared_ok)."""
    import paho.mqtt.client as mqtt

    got = {}
    first_at = {"t": None}
    last_at = {"t": None}

    def on_connect(c, u, f, rc, props=None):
        c.subscribe(topic_base + "/#", qos=1)

    def on_message(c, u, msg):
        if msg.retain:
            got[msg.topic] = bytes(msg.payload)
        now = time.time()
        if first_at["t"] is None:
            first_at["t"] = now
        last_at["t"] = now

    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="zt-collect-" + uuid.uuid4().hex[:8],
                    protocol=mqtt.MQTTv311)
    c.on_connect = on_connect
    c.on_message = on_message
    c.tls_set()
    c.connect(host, port, keepalive=30)
    c.loop_start()
    deadline = time.time() + wait
    quiet = 3.0
    while time.time() < deadline:
        time.sleep(0.25)
        if first_at["t"] is not None and last_at["t"] and time.time() - last_at["t"] > quiet:
            break
    # очищаем обработанные retained-сообщения
    cleared = 0
    for topic in list(got.keys()):
        try:
            info = c.publish(topic, b"", qos=1, retain=True)
            info.wait_for_publish(timeout=5)
            if info.is_published():
                cleared += 1
        except Exception:
            pass
    time.sleep(0.5)
    try:
        c.loop_stop()
        c.disconnect()
    except Exception:
        pass
    return list(got.items()), cleared


def parse_batches(messages: list) -> list:
    events = []
    for _topic, raw in messages:
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            continue
        if not isinstance(obj, dict) or obj.get("schema") != 1:
            continue
        inst = str(obj.get("install_id") or "")
        for ev in obj.get("events") or []:
            if not isinstance(ev, dict):
                continue
            eid = str(ev.get("id") or "")
            if not eid:
                continue
            props = ev.get("props") if isinstance(ev.get("props"), dict) else {}
            events.append({"id": eid, "install_id": inst[:64], "ts": ev.get("ts") or time.time(),
                           "app_version": str(props.get("app_version") or obj.get("app_version") or "")[:40],
                           "name": str(ev.get("name") or "")[:60], "props": props})
    return events


def build_report(events: list, days: int = 14, now: float | None = None) -> dict:
    now = now or time.time()
    since = now - days * 86400
    installs = {}
    for e in events:
        iid = e.get("install_id") or "?"
        d = installs.setdefault(iid, {"first": e.get("ts") or 0, "last": e.get("ts") or 0, "version": "",
                                      "os": "", "events": 0, "active": False})
        ts = float(e.get("ts") or 0)
        d["first"] = min(d["first"], ts) if d["first"] else ts
        d["last"] = max(d["last"], ts)
        d["events"] += 1
        if ts >= since:
            d["active"] = True
        p = e.get("props") or {}
        if e.get("app_version"):
            d["version"] = e.get("app_version")
        if p.get("os"):
            d["os"] = p.get("os")
    applied = collections.Counter()
    reasons = collections.Counter()
    engines = collections.Counter()
    failed = collections.Counter()
    tbest = collections.Counter()
    tapplied = collections.Counter()
    tu = {"runs": 0, "completed": 0, "cancelled": 0, "burst_requeues": 0}
    degrade = 0
    dns = collections.Counter()
    updates = collections.Counter()
    names = collections.Counter()
    for e in events:
        ts = float(e.get("ts") or 0)
        if ts < since:
            continue
        name = e.get("name") or ""
        p = e.get("props") or {}
        names[name] += 1
        if name == "app_start":
            engines[str(p.get("engine_mode") or "?")] += 1
        elif name == "strategy_applied":
            applied[str(p.get("id") or "?")] += 1
            reasons[str(p.get("reason") or "?")] += 1
            engines[str(p.get("engine_mode") or "?")] += 1
        elif name == "tuning_finished":
            tu["runs"] += 1
            tu["cancelled" if p.get("cancelled") else "completed"] += 1
            try:
                tu["burst_requeues"] += int(p.get("burst_requeues") or 0)
            except Exception:
                pass
            if p.get("best_id"):
                tbest[str(p.get("best_id"))] += 1
            if p.get("applied_id"):
                tapplied[str(p.get("applied_id"))] += 1
        elif name == "monitor_degraded":
            degrade += 1
            for pid in (p.get("failed_ids") or [])[:20]:
                failed[str(pid)] += 1
        elif name == "dns_applied":
            dns[f"{p.get('provider') or '?'}{' (DoH)' if p.get('encrypted') else ''}"] += 1
        elif name == "update_started":
            updates[str(p.get("to") or "?")] += 1
    versions = collections.Counter(d["version"] or "?" for d in installs.values())
    oses = collections.Counter(d["os"] for d in installs.values() if d["os"])
    return {
        "generated_at": now, "window_days": days,
        "installs_total": len(installs),
        "installs_active": sum(1 for d in installs.values() if d["active"]),
        "events_total": len(events),
        "versions": [{"version": k, "installs": v} for k, v in versions.most_common()],
        "os": [{"os": k, "installs": v} for k, v in oses.most_common(12)],
        "event_counts": dict(names.most_common()),
        "engines": [{"key": k, "count": v} for k, v in engines.most_common()],
        "applied_strategies": [{"key": k, "count": v} for k, v in applied.most_common(25)],
        "apply_reasons": dict(reasons.most_common()),
        "failed_probes": [{"key": k, "count": v} for k, v in failed.most_common(25)],
        "tuning": {**tu, "best": [{"key": k, "count": v} for k, v in tbest.most_common(15)],
                   "applied": [{"key": k, "count": v} for k, v in tapplied.most_common(15)]},
        "monitor_degradations": degrade,
        "dns": dict(dns.most_common()),
        "update_targets": dict(updates.most_common()),
    }


def report_text(r: dict) -> str:
    L = []
    L.append(f"ZapTune anonymous analytics — {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(r['generated_at']))}")
    L.append(f"window: {r['window_days']} days | installs total: {r['installs_total']} | active: {r['installs_active']} | events: {r['events_total']}")
    L.append("")
    L.append("Versions: " + ", ".join(f"{x['version']} ({x['installs']})" for x in r["versions"]))
    L.append("OS: " + ", ".join(f"{x['os']} ({x['installs']})" for x in r["os"]))
    L.append("Engines: " + ", ".join(f"{x['key']} ({x['count']})" for x in r["engines"]))
    L.append("Events (window): " + ", ".join(f"{k}={v}" for k, v in r["event_counts"].items()))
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
    L.append("  applied after tuning: " + ", ".join(f"{x['key']} ({x['count']})" for x in t["applied"][:10]))
    L.append(f"Monitor degradations: {r['monitor_degradations']} | DNS: {r['dns']} | updates: {r['update_targets']}")
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=DEFAULT_HOST)
    ap.add_argument("--port", type=int, default=DEFAULT_PORT)
    ap.add_argument("--topic", default=DEFAULT_TOPIC)
    ap.add_argument("--wait", type=float, default=float(os.environ.get("MQTT_WAIT", "18") or 18))
    ap.add_argument("--out", default="analytics/data/events.jsonl")
    ap.add_argument("--report-dir", default="analytics/data")
    args = ap.parse_args()

    out = Path(args.out)
    rdir = Path(args.report_dir)
    out.parent.mkdir(parents=True, exist_ok=True)
    rdir.mkdir(parents=True, exist_ok=True)

    existing = []
    seen = set()
    if out.is_file():
        for line in out.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                e = json.loads(line)
            except Exception:
                continue
            eid = e.get("id")
            if eid and eid not in seen:
                seen.add(eid)
                existing.append(e)

    msgs, cleared = collect_mqtt(args.host, args.port, args.topic.rstrip("/"), wait=args.wait)
    new_events = [e for e in parse_batches(msgs) if e["id"] not in seen]
    for e in new_events:
        seen.add(e["id"])
        existing.append(e)
    existing.sort(key=lambda e: float(e.get("ts") or 0))
    out.write_text("\n".join(json.dumps(e, ensure_ascii=False, separators=(",", ":")) for e in existing) + ("\n" if existing else ""),
                   encoding="utf-8", newline="\n")
    rep = build_report(existing)
    (rdir / "report.json").write_text(json.dumps(rep, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n")
    (rdir / "report.txt").write_text(report_text(rep), encoding="utf-8", newline="\n")
    print(f"mqtt messages={len(msgs)} cleared={cleared} new_events={len(new_events)} total_events={len(existing)} installs={rep['installs_total']}")


if __name__ == "__main__":
    main()
