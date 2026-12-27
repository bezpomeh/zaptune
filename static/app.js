/* ZapTune frontend */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
  const fmtTime = (t) => (t ? new Date(t * 1000).toLocaleTimeString("ru-RU", { hour12: false }) : "—");
  const fmtDate = (t) => (t ? new Date(t * 1000).toLocaleString("ru-RU", { hour12: false }) : "—");
  const fmtDur = (sec) => {
    sec = Math.max(0, Math.round(sec));
    const m = Math.floor(sec / 60), s = sec % 60;
    return m ? `${m}:${String(s).padStart(2, "0")}` : `${s} с`;
  };
  const numOrDash = (v, digits = 0, suffix = "") =>
    v == null || Number.isNaN(Number(v)) ? "—" : `${digits ? Number(v).toFixed(digits) : Math.round(Number(v))}${suffix}`;

  const PAGES = {
    overview: { title: "Обзор", sub: "состояние стратегии и сети" },
    tune: { title: "Автоподбор", sub: "все стратегии — один набор проверок для всего трафика" },
    monitor: { title: "Мониторинг", sub: "фоновый контроль и автопереподбор при деградации" },
    diag: { title: "Диагностика", sub: "полная проверка текущей сети" },
    dns: { title: "DNS", sub: "провайдер, свои серверы и шифрованный DoH" },
    tg: { title: "Telegram", sub: "встроенный MTProto-прокси (Flowseal tg-ws-proxy)" },
    warp: { title: "WARP", sub: "Cloudflare WARP и раздельное туннелирование по приложениям" },
    settings: { title: "Настройки", sub: "движок, автозагрузка, обновления, кандидаты и служебные действия" },
  };
  const CAT_LABEL = { blocked: "обход", normal: "обычный сайт", voice: "голос / UDP" };
  const RING_C = 2 * Math.PI * 66;

  const ui = {
    page: (location.hash || "#overview").slice(1),
    snap: null,
    fetching: false,
    timer: null,
    tuneSig: "",
    logSig: "",
    dnsDirty: false,
    dnsProvSig: "",
    tgDirty: false,
    tgBusy: false,
    dnsBusy: false,
    autoBusy: false,
    warpDraft: null,
    warpProcs: null,
    warpProcsSig: "",
    warpSelSig: "",
    warpBusy: false,
    updateBusy: false,
    updateInfo: null,
    updateErrShown: "",
    updateDoneShown: "",
    fastTimer: null,
    allCandsSig: "",
    orchHostsSig: "",
    orchHostBusy: false,
    amneziaBusy: false,
    amneziaSig: "",
    engineBusy: false,
    prev: { tuning: false, wasRunning: false, seenReady: false },
  };
  if (!PAGES[ui.page]) ui.page = "overview";

  /* ------------------------------ helpers ------------------------------ */
  let toastTimer = null;
  function toast(msg, type = "") {
    const el = $("toast");
    el.textContent = msg;
    el.className = "toast show " + type;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { el.className = "toast " + type; }, 3600);
  }

  async function api(path, body) {
    try {
      const r = await fetch(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body || {}),
      });
      const j = await r.json();
      if (!j.ok) toast(j.error || "Операция не выполнена", "err");
      return j;
    } catch (e) {
      toast("Нет связи с ZapTune: " + e, "err");
      return { ok: false, error: String(e) };
    }
  }

  function voiceConfirm() {
    const vg = ui.snap && ui.snap.voice_guard;
    if (vg && vg.enabled !== false && vg.active) {
      return confirm("Сейчас активен звонок Discord. Перезапуск движка может на пару секунд прервать звук. Продолжить?");
    }
    return true;
  }

  function scoreColor(v) {
    if (v == null) return "var(--dim)";
    if (v >= 80) return "var(--ok)";
    if (v >= 60) return "var(--accent)";
    if (v >= 40) return "var(--warn)";
    return "var(--bad)";
  }

  function activeMetrics(s) {
    const mon = s.monitor || {};
    if (mon.last_result && Object.keys(mon.last_result).length) {
      return { m: mon.last_result, probes: mon.probes || [], source: "быстрый набор" };
    }
    const tr = (s.tuning.results || []).find((r) => r.id === s.status.active_id && r.metrics && r.score != null);
    if (tr) return { m: tr.metrics, probes: tr.probes || [], source: "полный набор" };
    return null;
  }

  function candName(s, id) {
    if (id === "orchestra") return "Оркестратор Zapret (официальный)";
    const c = (s.candidates || []).find((x) => x.id === id);
    return c ? c.name : id || "—";
  }

  /* ------------------------------ navigation ------------------------------ */
  function setPage(page) {
    if (!PAGES[page]) page = "overview";
    if (page !== ui.page) {
      if (page === "dns") ui.dnsDirty = false;
      if (page === "tg") ui.tgDirty = false;
      if (page === "warp") { ui.warpDraft = null; ui.warpProcs = null; ui.warpSelSig = ""; }
    }
    ui.page = page;
    if (location.hash !== "#" + page) history.replaceState(null, "", "#" + page);
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.page === page));
    document.querySelectorAll(".page").forEach((p) => { p.hidden = p.id !== "page-" + page; });
    $("page-title").textContent = PAGES[page].title;
    $("page-sub").textContent = PAGES[page].sub;
    if (ui.snap) renderAll(ui.snap);
    if (page === "warp") warpLoadProcs();
  }

  /* ------------------------------ header ------------------------------ */
  function renderHeader(s) {
    const st = s.status;
    const chip = $("status-chip");
    const text = $("status-text");
    let cls = "", label = "";
    if (s.tuning.running) { cls = "busy"; label = "Автоподбор стратегий…"; }
    else if (st.engine_off) { cls = "bad"; label = "Движок остановлен"; }
    else if (st.winws2_running) { cls = "ok"; label = `winws2 активен${st.winws2_pid ? " · PID " + st.winws2_pid : ""}`; }
    else if (!st.can_control) { cls = "warn"; label = "Только диагностика"; }
    else { cls = "bad"; label = "winws2 остановлен"; }
    chip.className = "status-chip " + cls;
    text.textContent = label;

    // одна кнопка на запуск и остановку движка
    const eb = $("btn-engine");
    const engineOff = !!st.engine_off || !st.winws2_running;
    eb.disabled = !st.can_control || !!s.tuning.running || !!ui.engineBusy;
    eb.classList.toggle("danger-ghost", !engineOff);
    eb.classList.toggle("primary", engineOff);
    $("btn-engine-text").textContent = ui.engineBusy ? "…" : (engineOff ? "Запустить движок" : "Остановить движок");
    eb.title = !st.can_control ? "Нужны права администратора" : (s.tuning.running ? "Идёт автоподбор — дождитесь завершения" :
      (engineOff ? "Применить активную стратегию и запустить winws2" : "Остановить winws2 и поставить фоновые проверки на паузу"));

    const pill = $("admin-pill");
    if (s.meta.simulate) {
      pill.className = "foot-pill";
      $("admin-pill-text").textContent = "режим симуляции";
    } else if (st.admin) {
      pill.className = "foot-pill ok";
      $("admin-pill-text").textContent = "права администратора";
    } else {
      pill.className = "foot-pill bad";
      $("admin-pill-text").textContent = "нет прав администратора";
    }
    $("version-label").textContent = "v" + s.meta.version;

    const badge = $("nav-tune-badge");
    if (s.tuning.running) {
      const total = s.tuning.total || 1;
      badge.hidden = false;
      badge.textContent = `${Math.min(total, s.tuning.current_index + 1)}/${total}`;
    } else {
      badge.hidden = true;
    }
    const monNav = document.querySelector('.nav-item[data-page="monitor"]');
    if (monNav) monNav.classList.toggle("mon-on", !!(s.settings.monitor_enabled && s.status.active_id && st.can_control));
    const dnsNav = document.querySelector('.nav-item[data-page="dns"]');
    if (dnsNav) dnsNav.classList.toggle("dns-on", !!(s.dns && ((s.dns.dnscrypt && s.dns.dnscrypt.running) || s.dns.has_saved)));
    const tgNav = document.querySelector('.nav-item[data-page="tg"]');
    if (tgNav) tgNav.classList.toggle("tg-on", !!(s.tgproxy && s.tgproxy.running));
    const warpNav = document.querySelector('.nav-item[data-page="warp"]');
    if (warpNav) {
      const w = s.warp || {};
      const os = (w.official && w.official.status) || "";
      warpNav.classList.toggle("warp-on", !!((w.split && w.split.running) || /^connected$/i.test(os) || /^connecting$/i.test(os)));
    }

    // overview main buttons
    const btnTune = $("btn-tune-main");
    btnTune.disabled = !st.can_control && !s.tuning.running;
    btnTune.classList.toggle("primary", !s.tuning.running);
    btnTune.classList.toggle("danger", s.tuning.running);
    $("btn-tune-main-text").textContent = s.tuning.running ? "Остановить подбор" : "Запустить автоподбор";
    const diagBusy = s.diagnostics.running || s.tuning.running;
    const btnDiag = $("btn-diag-main");
    btnDiag.disabled = diagBusy;
    $("btn-diag-main-text").textContent = s.diagnostics.running ? "Проверка идёт…" : "Проверить сеть";
  }

  /* ------------------------------ overview ------------------------------ */
  function renderOverview(s) {
    const st = s.status;
    const mon = s.monitor;
    const tun = s.tuning;
    const am = activeMetrics(s);
    const m = am ? am.m : null;

    $("ov-strategy").textContent = st.active_id ? candName(s, st.active_id) : "Стратегия не выбрана";
    let desc;
    if (tun.running) {
      desc = `Идёт подбор: проверяется «${tun.current_name || "…"}» (${tun.current_index + 1} из ${tun.total || "?"}). Стратегия будет применена автоматически.`;
    } else if (st.active_id === "orchestra" && s.settings.engine_mode === "orchestrator") {
      desc = s.settings.monitor_enabled
        ? `Официальный оркестратор Zapret активен. Фоновый контроль каждые ${s.settings.monitor_interval} с: при сбое — быстрая перепроверка (через 5 с), при подтверждённой деградации оркестратор перезапускается (не чаще раза в 5 минут).`
        : "Официальный оркестратор Zapret активен. Фоновый контроль выключен — включите его на вкладке «Мониторинг».";
    } else if (st.active_id) {
      desc = s.settings.monitor_enabled
        ? `Стратегия активна. Фоновый контроль каждые ${s.settings.monitor_interval} с${s.settings.auto_retune ? ", при деградации — автоматический переподбор" : ""}.`
        : "Стратегия активна. Фоновый контроль выключен — включите его на вкладке «Мониторинг».";
    } else {
      desc = "Стратегия ещё не выбрана. Запустите автоподбор — ZapTune проверит все стратегии на реальном трафике и выберет лучшую.";
    }
    if (st.engine_off && !tun.running) desc = "Движок остановлен вручную: winws2 не запущен, фоновые проверки на паузе. Нажмите «Запустить движок» вверху, чтобы включить обход снова.";
    $("ov-mode-desc").textContent = desc;

    const chips = [];
    if (s.meta.simulate) chips.push(`<span class="chip warn"><i class="dot"></i>Симуляция</span>`);
    if (st.can_control) chips.push(`<span class="chip ok"><i class="dot"></i>Права администратора</span>`);
    else chips.push(`<span class="chip warn"><i class="dot"></i>Без прав администратора</span>`);
    if (st.winws2_running) chips.push(`<span class="chip ok"><i class="dot"></i>winws2 активен</span>`);
    else if (st.can_control) chips.push(`<span class="chip bad"><i class="dot"></i>winws2 остановлен</span>`);
    if (st.official_gui_running) chips.push(`<span class="chip warn"><i class="dot"></i>Официальный Zapret запущен</span>`);
    if (st.active_id) {
      if (s.settings.monitor_enabled) chips.push(`<span class="chip accent"><i class="dot"></i>Мониторинг · ${s.settings.monitor_interval} с</span>`);
      else chips.push(`<span class="chip"><i class="dot"></i>Мониторинг выключен</span>`);
      if (s.settings.auto_retune) chips.push(`<span class="chip accent"><i class="dot"></i>Автопереподбор</span>`);
    }
    if (st.engine_off) chips.push(`<span class="chip bad"><i class="dot"></i>Движок остановлен</span>`);
    if (s.settings.engine_mode === "orchestrator") chips.push(`<span class="chip accent"><i class="dot"></i>Движок: Оркестратор Zapret</span>`);
    if (s.tgproxy && s.tgproxy.running) chips.push(`<span class="chip"><i class="dot"></i>Telegram-прокси</span>`);
    if (s.warp && s.warp.split && s.warp.split.running) chips.push(`<span class="chip"><i class="dot"></i>${(s.warp.config && s.warp.config.provider === "amnezia") ? "Amnezia split" : "WARP split"}</span>`);
    if (s.voice_guard && s.voice_guard.enabled !== false && s.voice_guard.active) chips.push(`<span class="chip warn"><i class="dot"></i>Звонок Discord — автопереподбор отложен</span>`);
    if (mon.degraded_reason) chips.push(`<span class="chip bad"><i class="dot"></i>Деградация: ${esc(mon.degraded_reason)}</span>`);
    $("ov-chips").innerHTML = chips.join("");

    // ring
    let score = null, scoreLabel = "из 100";
    if (m && m.score != null) { score = Number(m.score); scoreLabel = `${am.source} · из 100`; }
    else if (mon.baseline && mon.baseline > 0) { score = Number(mon.baseline); scoreLabel = "базовый уровень · из 100"; }
    const ring = $("ov-ring-fg");
    ring.style.strokeDasharray = String(RING_C);
    ring.style.strokeDashoffset = String(RING_C * (1 - clamp(score == null ? 0 : score, 0, 100) / 100));
    ring.style.opacity = score == null ? "0.25" : "1";
    $("ov-score").textContent = score == null ? "—" : String(Math.round(score));
    $("ov-ring-sub").textContent = scoreLabel;

    // metric cards
    const health = m && m.health != null ? Number(m.health) : null;
    $("ov-health").textContent = health == null ? "—" : Math.round(health) + "%";
    const hbar = $("ov-health-bar");
    hbar.style.width = clamp(health || 0, 0, 100) + "%";
    hbar.className = "bar-fill " + (health == null ? "ok" : health >= 80 ? "ok" : health >= 60 ? "warn" : "bad");
    $("ov-health-sub").textContent = m && m.total ? `пройдено проверок: ${m.ok_count} из ${m.total}` : "проверок пока нет";

    $("ov-ttfb").innerHTML = m && m.avg_ttfb != null ? `${Math.round(m.avg_ttfb)}<small>мс</small>` : "—";
    $("ov-ttfb-sub").textContent = m && m.avg_ttfb != null
      ? `среднее TTFB · штраф за задержку −${m.lat_pen ?? 0}`
      : "среднее время до первого байта";

    if (m && m.voice_rtt != null) {
      $("ov-voice").innerHTML = `${Math.round(m.voice_rtt)}<small>мс</small>`;
      $("ov-voice-sub").textContent = `потери UDP ${Math.round((m.voice_loss || 0) * 100)}% · штраф −${m.voice_pen ?? 0}`;
    } else if (m) {
      $("ov-voice").textContent = "нет ответа";
      $("ov-voice-sub").textContent = `потери UDP ${Math.round((m.voice_loss || 0) * 100)}% · голосовой UDP не проходит`;
    } else {
      $("ov-voice").textContent = "—";
      $("ov-voice-sub").textContent = "STUN RTT и потери пакетов";
    }

    const base = mon.baseline && mon.baseline > 0 ? Number(mon.baseline) : null;
    $("ov-baseline").innerHTML = base ? `${Math.round(base)}<small>/ 100</small>` : "—";
    if (mon.degraded_reason) {
      $("ov-baseline-sub").innerHTML = `<span style="color:var(--bad)">деградация [${mon.consecutive_bad}/2]: ${esc(mon.degraded_reason)}</span>`;
    } else if (base) {
      $("ov-baseline-sub").textContent = `порог переподбора: ${Math.round(Math.max(55, base * 0.72) * 10) / 10}`;
    } else {
      $("ov-baseline-sub").textContent = "появится после первой проверки";
    }

    // probes
    const probes = (am && am.probes) || [];
    $("ov-probes-sub").textContent = am ? `${am.source} · ${fmtTime(mon.last_check || s.diagnostics.at)}` : "быстрый набор мониторинга";
    $("ov-probes-time").textContent = probes.length ? fmtTime(mon.last_check || s.diagnostics.at) : "—";
    $("ov-probes").innerHTML = probes.length ? probes.map(probeHtml).join("") : `<div class="empty">Проверок ещё не было</div>`;

    // log
    const log = s.log || [];
    const shown = log.slice(-14).reverse();
    const sig = log.length ? `${log.length}:${log[log.length - 1].t}:${ui.page}` : "0";
    if (sig !== ui.logSig) {
      ui.logSig = sig;
      $("ov-log").innerHTML = shown.length
        ? shown.map((e) => `<div class="log-item ${esc(e.level)}"><span class="log-time">${fmtTime(e.t)}</span><span class="log-msg">${esc(e.msg)}</span></div>`).join("")
        : `<div class="empty">Пока пусто</div>`;
    }
  }

  function probeHtml(p) {
    const ok = !!p.ok;
    let metric, sub = "";
    if (p.type === "stun") {
      metric = ok && p.rtt_ms != null ? `${p.rtt_ms} мс` : "нет ответа";
      sub = `потери ${Math.round((p.loss || 0) * 100)}% · ${p.replies || 0}/${p.tries || 0}`;
    } else if (p.type === "ws") {
      metric = ok && p.ttfb_ms != null ? `${p.ttfb_ms} мс` : (p.error || "ошибка");
      sub = ok ? "WebSocket 101 · Hello (op 10)" : (p.status ? `HTTP ${p.status}` : "");
    } else if (p.type === "ytvideo") {
      metric = ok && p.ttfb_ms != null ? `${p.ttfb_ms} мс` : (p.error || "ошибка");
      sub = ok ? `до первого байта видео · ${p.video_host || p.host} · ${Math.round((p.video_bytes || 0) / 1024)} КБ` : `player API ${p.api_ms != null ? Math.round(p.api_ms) + " мс" : "—"}${p.video_host ? " · " + p.video_host : ""}`;
    } else {
      metric = ok && p.ttfb_ms != null ? `${p.ttfb_ms} мс` : (p.error || "ошибка");
      if (ok) sub = `conn ${p.conn_ms ?? "—"} · tls ${p.tls_ms ?? "—"} · ${p.speed_kbps ?? "—"} КБ/с`;
      else if (p.error) sub = p.status ? `${p.error}` : "";
    }
    const hostLine = p.type === "stun" ? `${p.host}:${p.port}` : (p.host || "");
    return `<div class="probe ${ok ? "" : "fail"}">
      <span class="probe-dot"></span>
      <div class="probe-main">
        <div class="probe-name">${esc(p.name)} <span class="probe-cat">${esc(CAT_LABEL[p.category] || p.category || "")}</span></div>
        <div class="probe-host">${esc(hostLine)}</div>
      </div>
      <div class="probe-metric"><b>${esc(metric)}</b>${sub ? `<span>${esc(sub)}</span>` : ""}</div>
    </div>`;
  }

  /* ------------------------------ tune ------------------------------ */
  function renderTune(s) {
    const tun = s.tuning;
    const results = tun.results || [];
    const total = tun.total || results.length || (s.candidates || []).length;
    const done = results.filter((r) => r.status === "done").length;
    const running = !!tun.running;
    const orchMode = (s.settings.engine_mode || "winws2") === "orchestrator";

    $("btn-tune-start").hidden = running;
    $("btn-tune-stop").hidden = !running;
    $("btn-tune-start").disabled = !s.status.can_control || running || s.diagnostics.running || orchMode;
    $("btn-tune-start").title = orchMode ? "В режиме официального оркестратора Zapret общий подбор пресетов winws2 не используется" : (s.status.can_control ? "" : "Нужны права администратора");

    let stateLabel, current;
    const nowS = s.now || Date.now() / 1000;
    const pauseLeft = tun.pause_until ? Math.max(0, tun.pause_until - nowS) : 0;
    if (running && pauseLeft > 0) {
      stateLabel = "ИДЁТ ПОДБОР · ПАУЗА";
      current = `Сейчас работает «${candName(s, s.status.active_id)}» · следующая проверка (${Math.min(tun.current_index + 2, total)} из ${total}) через ${Math.ceil(pauseLeft)} с`;
    } else if (running) {
      stateLabel = "ИДЁТ ПОДБОР";
      current = `Проверяется: «${tun.current_name || "…"}» (${tun.current_index + 1} из ${total})` +
        (s.status.active_id ? ` · сейчас применена: «${candName(s, s.status.active_id)}»` : "");
    } else if (tun.finished_at) {
      stateLabel = tun.cancelled ? "ОТМЕНЕНО" : "ЗАВЕРШЕНО";
      const best = tun.best_id ? results.find((r) => r.id === tun.best_id) : null;
      current = best ? `Лучшая стратегия: «${best.name}» · оценка ${best.score}` : "Ни одна стратегия не прошла проверку";
    } else if (orchMode) {
      stateLabel = "ОРКЕСТРАТОР ZAPRET";
      current = "Официальный оркестратор Zapret сам подбирает стратегии для каждого соединения (как в официальном Zapret) — общий перебор пресетов winws2 в этом режиме не запускается. Он нужен только для классического движка winws2.";
    } else {
      stateLabel = "ГОТОВ К ЗАПУСКУ";
      current = "Кандидаты ещё не проверялись";
    }
    $("tune-state-label").textContent = stateLabel;
    $("tune-current").textContent = current;
    const shownIdx = running ? tun.current_index + 1 : done;
    $("tune-counter").textContent = `${shownIdx} / ${total}`;
    const pct = total ? clamp(((running ? tun.current_index + 0.5 : done) / total) * 100, 0, 100) : 0;
    $("tune-progress-bar").style.width = pct.toFixed(0) + "%";

    if (tun.best_id) {
      const best = results.find((r) => r.id === tun.best_id);
      $("tune-best").textContent = best ? `${best.name} — ${best.score}` : candName(s, tun.best_id);
    } else {
      $("tune-best").textContent = "—";
    }
    if (tun.started_at) {
      const end = tun.running ? (s.now || Date.now() / 1000) : (tun.finished_at || s.now);
      $("tune-elapsed").textContent = fmtDur(end - tun.started_at);
    } else {
      $("tune-elapsed").textContent = "—";
    }
    renderAllCands(s);

    const order = { running: 0, pending: 1, done: 2, invalid: 3 };
    const withIdx = results.map((r, i) => ({ ...r, _i: i }));
    const finished = withIdx.filter((r) => r.status === "done").sort((a, b) => (b.rank ?? -999) - (a.rank ?? -999) || (b.score ?? -1) - (a.score ?? -1));
    const rest = withIdx.filter((r) => r.status !== "done").sort((a, b) => (order[a.status] ?? 9) - (order[b.status] ?? 9) || a._i - b._i);
    const rows = [...finished, ...rest];

    const sig = JSON.stringify([running, tun.active, s.status.active_id, s.status.can_control, rows.map((r) => [r.id, r.status, r.score, r.rank])]);
    if (sig === ui.tuneSig) return;
    ui.tuneSig = sig;

    const tbody = $("tune-results");
    const empty = $("tune-empty");
    if (!rows.length) {
      tbody.innerHTML = "";
      empty.hidden = false;
      return;
    }
    empty.hidden = true;
    let doneRank = 0;
    tbody.innerHTML = rows.map((r) => {
      const isActive = r.id === s.status.active_id;
      const trCls = r.status === "running" ? "row-running" : isActive ? "row-active" : "";
      let rankCell = `<span class="num-muted">—</span>`;
      if (r.status === "done") rankCell = String(++doneRank);
      const sc = r.score != null ? Number(r.score) : null;
      const scoreCell = sc != null
        ? `<div class="score-cell"><span class="score-num" style="color:${scoreColor(sc)}">${sc}</span><div class="score-bar"><div style="width:${clamp(sc, 0, 100)}%;background:${scoreColor(sc)}"></div></div></div>`
        : `<span class="num-muted">—</span>`;
      const m = r.metrics && Object.keys(r.metrics).length ? r.metrics : null;
      const health = m && m.health != null ? Math.round(m.health) + "%" : "—";
      const ttfb = m && m.avg_ttfb != null ? Math.round(m.avg_ttfb) + " мс" : "—";
      const voice = m
        ? (m.voice_rtt != null ? `${Math.round(m.voice_rtt)} мс · ${Math.round((m.voice_loss || 0) * 100)}%` : `${Math.round((m.voice_loss || 0) * 100)}% потерь`)
        : "—";
      const crit = m ? (m.crit_fail > 0 ? `<span style="color:var(--bad);font-weight:700">${m.crit_fail}</span>` : `<span style="color:var(--ok)">0</span>`) : "—";
      let statusCell;
      if (r.status === "done") statusCell = `<span class="st-done">✓ проверено</span>`;
      else if (r.status === "running") statusCell = `<span class="st-running">● идёт проверка…</span>`;
      else if (r.status === "invalid") statusCell = `<span class="st-invalid">✕ не запустилась</span>`;
      else statusCell = `<span class="st-pending">в очереди</span>`;
      let action = "";
      if (isActive) action = `<span class="tag ok">активна</span>`;
      else if (r.status === "done" && s.status.can_control && !running && !s.diagnostics.running) action = `<button class="btn tiny" data-apply="${esc(r.id)}">Применить</button>`;
      const errLine = r.status === "invalid" && r.error ? `<div class="err-txt">${esc(String(r.error).slice(0, 120))}</div>` : "";
      return `<tr class="${trCls}">
        <td class="num">${rankCell}</td>
        <td><div class="cand-name">${esc(r.name)}${r.source === "custom" || r.source === "user" ? `<span class="tag accent">своя</span>` : r.source === "flowseal" ? `<span class="tag accent">Flowseal 1.10.3</span>` : r.source === "flowseal2" ? `<span class="tag accent">Flowseal 2.0.0</span>` : r.source === "community" ? `<span class="tag accent">Сообщество</span>` : ""}</div><div class="cand-preset">${esc(r.preset || "")}</div>${errLine}</td>
        <td>${scoreCell}</td>
        <td>${health}</td>
        <td>${ttfb}</td>
        <td>${voice}</td>
        <td class="num">${crit}</td>
        <td>${statusCell}</td>
        <td>${action}</td>
      </tr>`;
    }).join("");
  }

  function candTag(source) {
    if (source === "custom") return `<span class="tag accent">своя</span>`;
    if (source === "user") return `<span class="tag accent">своя · zapret</span>`;
    if (source === "flowseal") return `<span class="tag accent">Flowseal 1.10.3</span>`;
    if (source === "flowseal2") return `<span class="tag accent">Flowseal 2.0.0</span>`;
    if (source === "community") return `<span class="tag accent">Сообщество</span>`;
    return `<span class="tag">встроенная</span>`;
  }

  function renderAllCands(s) {
    const cands = s.candidates || [];
    $("tune-all-count").textContent = String(cands.length);
    const busy = !!s.tuning.running || !!s.diagnostics.running || !s.status.can_control;
    const sig = JSON.stringify([cands.map((c) => [c.id, c.name, c.source]), s.status.active_id, busy,
      (s.orchestrator && s.orchestrator.hosts || []).map((h) => [h.strategy_id, h.active])]);
    if (sig === ui.allCandsSig) return;
    ui.allCandsSig = sig;
    const hostmap = {};
    ((s.orchestrator && s.orchestrator.hosts) || []).forEach((h) => {
      if (h.strategy_id && h.mode !== "base") hostmap[h.strategy_id] = (hostmap[h.strategy_id] || 0) + 1;
    });
    $("tune-all-cands").innerHTML = cands.map((c, i) => {
      const active = c.id === s.status.active_id;
      const action = active ? "" : `<button class="btn tiny" data-apply-cand="${esc(c.id)}" ${busy ? "disabled" : ""} title="${busy ? "Дождитесь завершения подбора/диагностики или запустите от имени администратора" : "Применить этот пресет"}">Применить</button>`;
      const hostRules = hostmap[c.id] ? ` <span class="tag">+${hostmap[c.id]} per-host</span>` : "";
      return `<div class="cand-apply-row">
        <span class="cand-idx">${i + 1}</span>
        <div class="ca-main">
          <div class="ca-name">${esc(c.name)} ${candTag(c.source)} ${active ? `<span class="tag ok">активна</span>` : ""}${hostRules}</div>
          <div class="ca-file">${esc(c.preset || "")}</div>
        </div>
        <div>${action}</div>
      </div>`;
    }).join("");
  }

  /* ------------------------------ monitor ------------------------------ */
  function renderMonitor(s) {
    const mon = s.monitor;
    const set = s.settings;
    const can = s.status.can_control;

    const en = $("mon-enabled");
    en.disabled = !can;
    if (en.checked !== !!set.monitor_enabled) en.checked = !!set.monitor_enabled;
    const ar = $("mon-autoretime");
    ar.disabled = !can;
    if (ar.checked !== !!set.auto_retune) ar.checked = !!set.auto_retune;
    $("mon-autoretime-label").textContent = set.auto_retune ? "включён" : "выключен";
    const sel = $("mon-interval");
    sel.disabled = !can;
    const want = String(set.monitor_interval);
    if (sel.value !== want) {
      if ([...sel.options].some((o) => o.value === want)) sel.value = want;
      else {
        const o = document.createElement("option");
        o.value = want; o.textContent = want;
        sel.appendChild(o); sel.value = want;
      }
    }

    const now = s.now || Date.now() / 1000;
    if (s.status.engine_off) $("mon-next").textContent = "движок остановлен";
    else if (!set.monitor_enabled) $("mon-next").textContent = "выключен";
    else if (s.tuning.running) $("mon-next").textContent = "после подбора";
    else if (!s.status.active_id) $("mon-next").textContent = "нет стратегии";
    else if (mon.next_check && mon.next_check > now) $("mon-next").textContent = `через ${Math.ceil(mon.next_check - now)} с`;
    else $("mon-next").textContent = "скоро";
    $("mon-counts").textContent = `${mon.checks || 0} / ${mon.retunes || 0}`;

    const line = $("mon-degraded");
    const lr = mon.last_result && Object.keys(mon.last_result).length ? mon.last_result : null;
    if (!can) {
      line.className = "status-line warn";
      line.textContent = "Нужны права администратора: ZapTune запущен в режиме диагностики и не управляет winws2.";
    } else if (!s.status.active_id) {
      line.className = "status-line";
      line.textContent = "Активная стратегия не выбрана — запустите автоподбор на вкладке «Автоподбор».";
    } else if (mon.consecutive_bad > 0 && mon.degraded_reason) {
      line.className = "status-line " + (mon.consecutive_bad >= 2 ? "bad" : "warn");
      line.textContent = `${mon.consecutive_bad >= 2 ? "Подтверждённая деградация" : "Подозрение на деградацию"} [${mon.consecutive_bad}/2]: ${mon.degraded_reason}`;
    } else if (lr) {
      line.className = "status-line ok";
      line.textContent = `Стабильно · оценка ${lr.score} · здоровье ${lr.health}% · TTFB ${lr.avg_ttfb != null ? Math.round(lr.avg_ttfb) + " мс" : "—"} · голос ${lr.voice_rtt != null ? Math.round(lr.voice_rtt) + " мс" : "—"}`;
    } else if (!set.monitor_enabled) {
      line.className = "status-line";
      line.textContent = "Мониторинг выключен.";
    } else {
      line.className = "status-line";
      line.textContent = "Ожидание первой проверки…";
    }

    const cd = $("mon-cooldown");
    if (mon.cooldown_until && mon.cooldown_until > now) cd.textContent = `Повторный автопереподбор возможен через ${Math.ceil(mon.cooldown_until - now)} с`;
    else if (s.settings.auto_retune && set.monitor_enabled) cd.textContent = (set.engine_mode === "orchestrator")
      ? "При сбое — быстрая перепроверка (через 5 с); при подтверждении оркестратор Zapret перезапустится (не чаще раза в 5 минут)"
      : "При сбое — перепроверка через 60 с; при подтверждении запустится переподбор стратегий";
    else cd.textContent = "";

    // защита звонков Discord
    const vg = s.voice_guard || {};
    const vgEl = $("mon-voice-guard");
    const vgOn = vg.enabled !== false;
    if (vgEl.checked !== vgOn) vgEl.checked = vgOn;
    vgEl.disabled = !can;
    $("mon-voice-guard-label").textContent = vgOn ? "защита звонков Discord" : "защита звонков выключена";
    const vline = $("mon-voice-line");
    if (vgOn && vg.active) {
      vline.hidden = false;
      vline.textContent = `Активен ${vg.reason || "звонок Discord"} — автоматические переподборы и переключение стратегий отложены до конца звонка. Ручные действия доступны.`;
    } else {
      vline.hidden = true;
    }
    $("btn-sim-voice").hidden = !s.meta.simulate;
    $("btn-sim-voice").textContent = s.settings._sim_voice_call ? "Убрать симуляцию звонка" : "Смоделировать звонок Discord (симуляция)";

    $("btn-diag-mon").disabled = s.diagnostics.running || s.tuning.running;
    $("btn-sim-degrade").hidden = !s.meta.simulate;

    // probes
    const probes = mon.probes || [];
    $("mon-probes-sub").textContent = mon.last_check ? `проверено ${fmtTime(mon.last_check)}` : "—";
    $("mon-probes").innerHTML = probes.length ? probes.map(probeHtml).join("") : `<div class="empty">Проверок ещё не было</div>`;

    // history
    const hist = mon.history || [];
    const tbody = $("mon-history");
    const shown = hist.slice(-25).reverse();
    tbody.innerHTML = shown.map((h) => `<tr>
      <td>${fmtTime(h.t)}</td>
      <td style="color:${scoreColor(h.score)};font-weight:650">${h.score}</td>
      <td>${h.ttfb != null ? Math.round(h.ttfb) + " мс" : "—"}</td>
      <td>${h.voice_rtt != null ? Math.round(h.voice_rtt) + " мс" : "—"}</td>
      <td>${Math.round((h.voice_loss || 0) * 100)}%</td>
      <td>${h.crit_fail ? `<span style="color:var(--bad)">${h.crit_fail}</span>` : "0"}</td>
    </tr>`).join("");
    $("mon-history-empty").hidden = shown.length > 0;

    renderOrch(s);
    renderChart(s);
  }

  function orchEventText(e, s) {
    switch (e.ev) {
      case "enable": return "Оркестратор Zapret (официальный) включён";
      case "disable": return "Оркестратор Zapret выключен (режим winws2)";
      case "orch_start": return `Официальный оркестратор Zapret запущен (${e.reason || ""})${e.vpn_ports && e.vpn_ports.length ? " · UDP-порт(ы) VPN " + e.vpn_ports.join(", ") + " исключены из перехвата winws2" : ""}`;
      case "orch_restart": return `Деградация подтверждена — перезапуск оркестратора Zapret: ${e.reason || ""}`;
      case "voice_defer": return `Звонок Discord активен — перезапуск оркестратора отложен (${e.reason || ""})`;
      case "pool": return `Пул обновлён (${e.reason || ""}): ${(e.items || []).map((id) => candName(s, id)).join(", ")}`;
      case "active": return `Активная стратегия: «${e.name || candName(s, e.id)}» (${e.reason || ""})${e.score != null ? " · оценка " + Math.round(e.score) : ""}`;
      case "locked": return e.id === "orchestra" ? `Оркестратор Zapret: канал в норме (оценка ${e.score})` : `Стратегия «${candName(s, e.id)}» подтверждена (оценка ${e.score}) — зафиксирована`;
      case "suspect": return e.id === "orchestra" ? `Плохая проверка оркестратора Zapret: ${e.reason || ""} — быстрая перепроверка через ${Math.round(e.retry_in || 5)} с` : `Первая плохая проверка «${candName(s, e.id)}»: ${e.reason || ""} — перепроверка через 60 с`;
      case "switch": return `Переключение: «${candName(s, e.frm)}» → «${e.to_name || candName(s, e.to)}»${e.score != null ? " (оценка " + Math.round(e.score) + ")" : ""} · ${e.reason || ""}`;
      case "pool_exhausted": return "Пул стратегий исчерпан — запущен полный переподбор";
      case "host_start": return `Per-host: подбор для ${e.host}${e.port && e.port !== 443 ? ":" + e.port : ""}${e.auto ? " (авто)" : ""}`;
      case "host_done": return e.mode === "base" ? `Per-host: для ${e.host} базовая стратегия уже работает — правило не нужно` : `Per-host: для ${e.host} выбрана «${e.strategy}»${e.ttfb != null ? " · " + Math.round(e.ttfb) + " мс" : ""} — правило добавлено`;
      case "host_fail": return `Per-host: для ${e.host} не найдено рабочее правило: ${e.reason || ""}`;
      case "host_cancelled": return `Per-host: подбор для ${e.host} отменён`;
      case "host_removed": return `Per-host: правило для ${e.host} удалено`;
      case "host_check": return `Per-host: проверка ${e.host} — ${e.ok ? "работает" : "не отвечает"}${e.ttfb != null ? " · " + Math.round(e.ttfb) + " мс" : ""}`;
      case "host_fail_check": return `Per-host: ${e.host} не отвечает [${e.fails}/2]${e.error ? " · " + e.error : ""}`;
      default: return String(e.ev || "");
    }
  }

  function orchTrafficText(e) {
    const ev = e.ev || "";
    const pool = String(e.pool || "").toUpperCase();
    const host = e.host || e.sni || e.ip || "—";
    const app = e.app ? ` · ${e.app}` : "";
    const strat = e.strategy || "pass";
    const kb = (b) => b >= 1048576 ? (b / 1048576).toFixed(1) + " МБ" : b >= 1024 ? Math.round(b / 1024) + " КБ" : String(b || 0) + " Б";
    if (ev === "choose" || ev === "try" || ev === "active") {
      return { lvl: "", text: `${pool ? "[" + pool + "] " : ""}${ev === "choose" ? "выбрана" : ev === "try" ? "проба" : "активна"} стратегия «${strat}» для ${host}${e.n != null ? ` · проб: ${e.n}` : ""}${app}` };
    }
    if (ev === "success") {
      const parts = [];
      if (e.in != null) parts.push(kb(Number(e.in) || 0));
      if (e.ttfb != null && Number(e.ttfb) >= 0) parts.push(`ответ ${e.ttfb} мс`);
      if (e.dur != null) parts.push(`${e.dur} мс`);
      if (e.why) parts.push(String(e.why));
      return { lvl: "ok", text: `✓ ${pool ? "[" + pool + "] " : ""}${host} — «${strat}» работает${parts.length ? " · " + parts.join(" · ") : ""}${app}` };
    }
    if (ev === "fail") {
      return { lvl: "bad", text: `✗ ${pool ? "[" + pool + "] " : ""}${host} — «${strat}» не сработала${e.why ? " · " + e.why : ""}${e.ip ? " · " + e.ip : ""}${app}` };
    }
    if (ev === "lock") {
      return { lvl: "ok", text: `закреплено: ${pool ? "[" + pool + "] " : ""}${host} → «${strat}»${e.ok != null ? ` (успехов ${e.ok}, провалов ${e.fail || 0})` : ""}` };
    }
    if (ev === "unlock") return { lvl: "warn", text: `снято закрепление: ${pool ? "[" + pool + "] " : ""}${host} — «${strat}»` };
    if (ev === "tunnel") return { lvl: "", text: `VPN-туннель не трогаем: ${e.name || ""}${e.driver ? " (" + e.driver + ")" : ""}` };
    if (ev === "unjudged") return { lvl: "", text: `результат не засчитан: ${host} [${pool}] «${strat}»${e.why ? " · " + e.why : ""}${app}` };
    if (ev === "addr_blocked") return { lvl: "warn", text: `адрес заблокирован: ${host}${e.ip ? " · " + e.ip : ""}${app}` };
    if (ev === "resumed") return { lvl: "", text: `соединение продолжилось после ожидания: ${host} [${pool}] «${strat}»${app}` };
    if (ev === "voice_ok" || ev === "voice_lost" || ev === "voice_cut") return { lvl: ev === "voice_ok" ? "ok" : "warn", text: `голос Discord (${ev}): ${host} [${pool}] «${strat}»${app}` };
    return { lvl: "", text: `${ev || "событие"}${host !== "—" ? " · " + host : ""}${e.pool ? " [" + e.pool + "]" : ""}${e.strategy ? " · " + e.strategy : ""}${e.why ? " · " + e.why : ""}` };
  }

  function renderOrch(s) {
    const o = s.orchestrator || {};
    const mode = s.settings.engine_mode || "winws2";
    const on = mode === "orchestrator";
    const tag = $("orch-tag");
    if (!on) { tag.className = "tag"; tag.textContent = "выключен · winws2"; }
    else if (!s.status.active_id || s.status.active_id !== "orchestra") { tag.className = "tag warn"; tag.textContent = "официальный · не запущен"; }
    else if (o.locked) { tag.className = "tag ok"; tag.textContent = "канал в норме"; }
    else { tag.className = "tag accent"; tag.textContent = "официальный · активен"; }
    const line = $("orch-status");
    if (!on) {
      line.className = "status-line";
      line.textContent = "Оркестратор Zapret выключен: ZapTune использует классический режим winws2 (один активный пресет + повторная проверка через минуту и переподбор после подтверждённой деградации). Включите «Оркестратор Zapret (официальный)» в разделе «Настройки → Движок и запуск».";
    } else if (!s.status.active_id || s.status.active_id !== "orchestra") {
      line.className = "status-line warn";
      line.textContent = "Оркестратор Zapret включён, но ещё не запущен — нажмите «Запустить движок» или примените любую стратегию.";
    } else if (o.locked) {
      line.className = "status-line ok";
      line.textContent = "Официальный orchestra runtime работает: канал в норме. При подтверждённой деградации (после быстрой перепроверки через 5 с) оркестратор будет перезапущен, но не чаще раза в 5 минут. Исправления ZapTune: Roblox — проверенные TCP/UDP-правила, голос Discord/STUN — фиксированное правило без перебора, прочий UDP — pass, UDP-порт VPN (WARP/Amnezia) не перехватывается.";
    } else {
      line.className = "status-line";
      line.textContent = "Официальный orchestra runtime работает: для каждого соединения (TLS, HTTP, QUIC, WireGuard, MTPROTO, DNS, TCP…) стратегия подбирается на ходу. Исправления ZapTune: Roblox — проверенные TCP/UDP-правила, голос Discord/STUN — фиксированное правило без перебора, прочий UDP — pass, UDP-порт VPN (WARP/Amnezia) не перехватывается.";
    }
    const pool = o.pool || [];
    const poolEl = $("orch-pool");
    const sig = JSON.stringify([mode, pool, s.status.active_id, o.locked, o.pos]);
    if (sig !== ui.orchSig) {
      ui.orchSig = sig;
      if (on) {
        poolEl.innerHTML = `<span class="muted">Стратегии перебирает встроенный оркестратор winws2 (runtime/orchestra, ${o.config ? esc(o.config) : "data/orchestra/orchestra.runtime.txt"}); пул пресетов ZapTune в этом режиме не используется, per-host правила отключены.</span>`;
      } else {
        poolEl.innerHTML = pool.length
          ? pool.map((p, i) => `<div class="orch-item ${p.id === s.status.active_id ? "active" : ""}"><span class="n">${i + 1}</span><span>${esc(candName(s, p.id))}</span><span class="s">${p.score != null ? Math.round(p.score) : "—"}</span></div>`).join("")
          : `<span class="muted">Пул ещё не сформирован.</span>`;
      }
    }
    const hostBox = $("orch-host-box");
    if (hostBox) hostBox.hidden = on;
    const ev = o.events || null;
    const evStats = $("orch-ev-stats"), evLine = $("orch-ev-stats-line"), evActs = $("orch-logs-actions");
    if (evStats) evStats.hidden = !on;
    if (evActs) evActs.hidden = !on;
    if (on) {
      if (evLine) {
        if (ev && ev.total) {
          evLine.className = "status-line ok";
          evLine.textContent = `Журнал оркестратора: событий ${ev.total} · успехов ${ev.success} · провалов ${ev.fail} · закреплено ${ev.lock} · сайтов ${ev.hosts} · программ ${ev.apps} · стратегий ${ev.strategies}` + (ev.updated ? ` · обновлён ${fmtTime(ev.updated)}` : "");
        } else {
          evLine.className = "status-line";
          evLine.textContent = "Оркестратор ещё не записал событий — журнал появится после первых соединений (data\\orchestra\\events.jsonl).";
        }
      }
      const ep = $("orch-logs-path");
      if (ep) ep.textContent = `data\\orchestra\\events.jsonl · data\\orchestra\\orchestra.sqlite · data\\winws2.log`;
    }
    const jt = $("orch-journal-title"), js = $("orch-journal-sub");
    if (jt) jt.textContent = on ? "Журнал работы оркестратора — все соединения" : "Журнал решений";
    if (js) js.textContent = on ? "choose — какая стратегия выбрана для сайта, success/fail — результат, lock — стратегия закреплена; пишет сам winws2 в data\\orchestra\\events.jsonl" : "последние события оркестратора";
    if (on) {
      const events = (ev && ev.events) || [];
      const last = events.length ? events[events.length - 1] : null;
      const esig = last ? `ev:${events.length}:${last.t}:${last.ev}:${last.host || ""}:${ev.total}:${ev.success}:${ev.fail}` : `ev0:${mode}`;
      if (esig !== ui.orchLogSig) {
        ui.orchLogSig = esig;
        const shown = events.slice().reverse();
        $("orch-journal").innerHTML = shown.length
          ? shown.map((e) => {
            const t = orchTrafficText(e);
            return `<div class="log-item ${t.lvl}"><span class="log-time">${fmtTime(e.t)}</span><span class="log-msg">${esc(t.text)}</span></div>`;
          }).join("")
          : `<div class="empty">Событий пока нет — оркестратор записывает их при первом же соединении любого приложения</div>`;
      }
    } else {
      const journal = o.journal || [];
      const jsig = journal.length ? `own:${journal.length}:${journal[journal.length - 1].t}:${s.status.active_id}:${mode}` : "own0";
      if (jsig !== ui.orchLogSig) {
        ui.orchLogSig = jsig;
        const shown = journal.slice(-20).reverse();
        $("orch-journal").innerHTML = shown.length
          ? shown.map((e) => {
            const lvl = e.ev === "switch" ? "ok" : (e.ev === "suspect" || e.ev === "pool_exhausted") ? "warn" : e.ev === "active" ? "info" : "";
            return `<div class="log-item ${lvl}"><span class="log-time">${fmtTime(e.t)}</span><span class="log-msg">${esc(orchEventText(e, s))}</span></div>`;
          }).join("")
          : `<div class="empty">Событий пока нет</div>`;
      }
    }
    renderOrchHosts(s, o);
  }

  function renderOrchHosts(s, o) {
    const ht = o.host_tuning || {};
    const running = !!ht.running;
    const can = !!s.status.can_control;
    const busy = running || !!s.tuning.running || ui.orchHostBusy;
    const btnT = $("btn-orch-host-tune"), btnC = $("btn-orch-host-cancel");
    btnT.hidden = running;
    btnC.hidden = !running;
    btnT.disabled = busy || !can;
    btnT.title = !can ? "Нужны права администратора" : (s.tuning.running ? "Идёт общий автоподбор" : "");
    $("orch-host-input").disabled = busy;
    $("orch-host-port").disabled = busy;
    const line = $("orch-host-status");
    if (running) {
      line.className = "status-line warn";
      const parts = [`Подбор для ${ht.host || "…"}`];
      if (ht.total) parts.push(`стратегия ${Math.min(ht.index + 1, ht.total)} из ${ht.total}`);
      if (ht.current) parts.push(`«${ht.current}»`);
      line.textContent = parts.join(" · ") + (ht.stage ? ` — ${ht.stage}` : "");
    } else if (ht.stage === "done" && ht.host) {
      const hp = (o.hosts || []).find((h) => h.host === ht.host);
      if (hp) {
        line.className = "status-line ok";
        line.textContent = `Готово: для ${hp.host} — ${hp.strategy_name || "—"} (${hp.ttfb != null ? Math.round(hp.ttfb) + " мс" : "—"})`;
      } else {
        line.className = "status-line bad";
        line.textContent = `Для ${ht.host} правило не найдено (подробности в журнале ниже)`;
      }
    } else if (!can) {
      line.className = "status-line warn";
      line.textContent = "Нужны права администратора: подбор для хоста управляет winws2.";
    } else {
      line.className = "status-line";
      line.textContent = "Укажите проблемный домен или IP и нажмите «Подобрать для хоста» — ZapTune проверит только его и добавит правило в конфиг winws2.";
    }
    const hosts = o.hosts || [];
    $("orch-hosts-empty").hidden = hosts.length > 0;
    const sig = JSON.stringify([hosts, running, busy]);
    if (sig === ui.orchHostsSig) return;
    ui.orchHostsSig = sig;
    $("orch-hosts").innerHTML = hosts.map((h) => {
      let st, stCls;
      if (!h.active) { st = h.family === "flowseal2" ? "неактивно (другой движок)" : "неактивно"; stCls = ""; }
      else if (h.mode === "base") { st = "база работает"; stCls = "ok"; }
      else if (h.status === "ok") { st = "работает"; stCls = "ok"; }
      else if (h.status === "warn") { st = "подозрение"; stCls = "warn"; }
      else { st = "не отвечает"; stCls = "bad"; }
      const ip = !h.is_ip && h.ips && h.ips.length ? `<div class="cand-preset">${esc(h.ips.join(", "))}</div>` : "";
      const rules = (h.rules || []).map((r) => `${r.proto}: ${r.pass ? "pass" : String(r.action || "").split(" ")[0].replace("--lua-desync=", "")}`).join(" · ");
      return `<tr>
        <td><div class="cand-name">${esc(h.host)}${h.port && h.port !== 443 ? ":" + h.port : ""}</div>${ip}</td>
        <td><div class="cand-name">${esc(h.strategy_name || "—")}</div><div class="cand-preset">${esc(rules)}</div></td>
        <td>${h.ttfb != null ? Math.round(h.ttfb) + " мс" : "—"}</td>
        <td><span class="tag ${stCls}">${esc(st)}</span></td>
        <td>${h.checked_at ? fmtTime(h.checked_at) : "—"}</td>
        <td style="white-space:nowrap"><button class="btn tiny" data-orch-check="${esc(h.host)}" ${busy ? "disabled" : ""}>Проверить</button> <button class="btn tiny danger-ghost" data-orch-remove="${esc(h.host)}" ${busy ? "disabled" : ""}>Удалить</button></td>
      </tr>`;
    }).join("");
  }

  function renderChart(s) {
    const svg = $("mon-chart");
    if (!svg) return;
    const hist = s.monitor.history || [];
    const H = 180;
    const W = Math.max(380, Math.round(svg.clientWidth || svg.parentElement.clientWidth || 800));
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    const L = 40, R = 18, T = 16, B = 22;
    const x0 = L, x1 = W - R, y0 = T, y1 = H - B;
    const y = (v) => y1 - (clamp(v, 0, 100) / 100) * (y1 - y0);
    const parts = [
      `<defs><linearGradient id="cf" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="#4cc2ff" stop-opacity="0.30"/><stop offset="100%" stop-color="#4cc2ff" stop-opacity="0"/></linearGradient></defs>`,
    ];
    for (const g of [0, 25, 50, 75, 100]) {
      parts.push(`<line x1="${x0}" y1="${y(g)}" x2="${x1}" y2="${y(g)}" stroke="rgba(148,163,184,0.11)" stroke-width="1"/>`);
      parts.push(`<text x="${x0 - 8}" y="${y(g) + 4}" text-anchor="end" font-size="11" fill="#5f6f88">${g}</text>`);
    }
    if (!hist.length) {
      parts.push(`<text x="${(x0 + x1) / 2}" y="${(y0 + y1) / 2}" text-anchor="middle" font-size="13" fill="#5f6f88">Нет данных для графика</text>`);
      svg.innerHTML = parts.join("");
      return;
    }
    const pts = hist.map((h, i) => ({
      x: hist.length === 1 ? (x0 + x1) / 2 : x0 + ((x1 - x0) * i) / (hist.length - 1),
      y: y(h.score),
      v: h.score,
      bad: !!(h.crit_fail > 0 || (h.voice_loss || 0) > 0.34),
    }));
    const bl = s.monitor.baseline;
    if (bl && bl > 0) {
      parts.push(`<line x1="${x0}" y1="${y(bl)}" x2="${x1}" y2="${y(bl)}" stroke="rgba(148,163,184,0.55)" stroke-width="1.2" stroke-dasharray="5 5"/>`);
    }
    const line = pts.map((p, i) => `${i ? "L" : "M"}${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(" ");
    parts.push(`<path d="${line} L${pts[pts.length - 1].x.toFixed(1)} ${y1} L${pts[0].x.toFixed(1)} ${y1} Z" fill="url(#cf)"/>`);
    parts.push(`<path d="${line}" fill="none" stroke="#4cc2ff" stroke-width="2.4" stroke-linejoin="round" stroke-linecap="round"/>`);
    const step = Math.max(1, Math.ceil(pts.length / 60));
    pts.forEach((p, i) => {
      if (i % step !== 0 && i !== pts.length - 1) return;
      const c = p.bad ? "#fb7185" : "#4cc2ff";
      parts.push(`<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="3" fill="#0b111b" stroke="${c}" stroke-width="2"/>`);
    });
    const last = pts[pts.length - 1];
    const anchor = last.x > x1 - 54 ? "end" : last.x < x0 + 54 ? "start" : "middle";
    parts.push(`<text x="${last.x.toFixed(1)}" y="${Math.max(13, last.y - 10).toFixed(1)}" text-anchor="${anchor}" font-size="12" font-weight="700" fill="#bae6fd">${Math.round(last.v)}</text>`);
    svg.innerHTML = parts.join("");
  }

  /* ------------------------------ diagnostics ------------------------------ */
  function renderDiag(s) {
    const d = s.diagnostics || {};
    const btn = $("btn-diag-run");
    btn.disabled = !!d.running || s.tuning.running;
    btn.querySelector("span").textContent = d.running ? "Проверяется…" : "Запустить проверку";

    const sum = d.summary;
    const sumEl = $("diag-summary");
    if (d.running) {
      sumEl.innerHTML = `<div class="empty">Идёт проверка сети: сайты, Roblox, CDN и голосовой UDP…</div>`;
    } else if (!sum) {
      sumEl.innerHTML = `<div class="empty">Проверка ещё не запускалась</div>`;
    } else {
      const ok = s.status.winws2_running;
      const voiceOk = sum.voice_rtt != null && (sum.voice_loss || 0) <= 0.34 && sum.voice_fail === 0;
      const fails = (sum.crit_fail || 0) + (sum.normal_fail || 0);
      sumEl.innerHTML = `
        <div class="dsum ${sum.score >= 75 ? "ok" : sum.score >= 50 ? "warn" : "bad"}"><div class="k">Оценка</div><div class="v">${sum.score}<small> / 100</small></div></div>
        <div class="dsum ${sum.ok_count === sum.total ? "ok" : sum.health >= 80 ? "ok" : "warn"}"><div class="k">Здоровье</div><div class="v">${Math.round(sum.health)}%<small> · ${sum.ok_count}/${sum.total}</small></div></div>
        <div class="dsum ${sum.avg_ttfb != null && sum.avg_ttfb < 600 ? "ok" : "warn"}"><div class="k">Средний TTFB</div><div class="v">${sum.avg_ttfb != null ? Math.round(sum.avg_ttfb) : "—"}<small> мс</small></div></div>
        <div class="dsum ${voiceOk ? "ok" : "bad"}"><div class="k">Голос / UDP</div><div class="v">${sum.voice_rtt != null ? Math.round(sum.voice_rtt) : "—"}<small> мс · потери ${Math.round((sum.voice_loss || 0) * 100)}%</small></div></div>
        <div class="dsum ${fails === 0 ? "ok" : "bad"}"><div class="k">Провалы</div><div class="v">${fails}<small> · крит. ${sum.crit_fail || 0}</small></div></div>`;
    }
    const probes = d.probes || [];
    $("diag-probes").innerHTML = probes.length ? probes.map(probeHtml).join("") : `<div class="empty">${d.running ? "" : "Результатов пока нет"}</div>`;
  }

  /* ------------------------------ DNS ------------------------------ */
  function renderDns(s) {
    const d = s.dns || {};
    const cfg = d.config || {};
    const providers = d.providers || [];
    const doh = d.doh_providers || [];

    // select options (перестраиваем только при изменении списка провайдеров)
    const provSig = JSON.stringify(providers.map((p) => [p.name, p.addresses, p.doh]));
    const sel = $("dns-provider");
    if (provSig !== ui.dnsProvSig) {
      ui.dnsProvSig = provSig;
      const cur = sel.value;
      sel.innerHTML = providers.map((p) =>
        `<option value="${esc(p.name)}">${esc(p.name)}${p.doh ? " · DoH" : ""} — ${esc((p.addresses || []).join(", "))}</option>`).join("")
        + `<option value="__custom__">Свои серверы…</option>`;
      if (cur && [...sel.options].some((o) => o.value === cur)) sel.value = cur;
    }

    const rProv = $("dns-provider");
    const rCustom = $("dns-custom");
    const rEnc = $("dns-encrypted");
    const rAuto = $("dns-auto");
    if (!ui.dnsDirty) {
      const wantProv = cfg.provider || "OpenDNS";
      if ([...sel.options].some((o) => o.value === wantProv) && sel.value !== wantProv) sel.value = wantProv;
      const wantCustom = (cfg.custom_servers || []).join(", ");
      if (document.activeElement !== rCustom) rCustom.value = wantCustom;
      rEnc.checked = !!cfg.encrypted;
    }
    rAuto.checked = !!cfg.auto_apply;

    const prov = sel.value || cfg.provider;
    const isCustom = prov === "__custom__";
    const dohOk = doh.includes(prov);
    $("dns-custom-wrap").hidden = !isCustom;
    if (!dohOk) rEnc.checked = false;
    rEnc.disabled = !dohOk;
    const encLabel = !dohOk ? "недоступно для этого провайдера" : rEnc.checked ? "включён (DoH через dnscrypt-proxy)" : "выключен";
    $("dns-encrypted-label").textContent = encLabel;
    $("dns-auto-label").textContent = rAuto.checked ? "включено" : "выключено";

    // адреса выбранного провайдера
    const addrEl = $("dns-addr");
    if (isCustom) {
      const list = rCustom.value.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
      addrEl.innerHTML = list.length ? `Будут прописаны серверы: <b>${esc(list.join(", "))}</b>` : "Введите один или несколько IP-адресов DNS-серверов.";
    } else {
      const p = providers.find((x) => x.name === prov);
      const addrs = p ? p.addresses || [] : [];
      addrEl.innerHTML = `Будут прописаны серверы: <b>${esc(addrs.join(", ") || "—")}</b>`
        + (dohOk ? ` · <span class="tag accent">поддерживает DoH</span>` : "");
    }

    // статус
    const tag = $("dns-state-tag");
    const dn = d.dnscrypt || {};
    if (dn.running) { tag.className = "tag ok"; tag.textContent = "DoH активен"; }
    else if (d.has_saved) { tag.className = "tag accent"; tag.textContent = "DNS изменён"; }
    else { tag.className = "tag"; tag.textContent = "не изменялся"; }

    const line = $("dns-result");
    if (d.error) { line.className = "status-line bad"; line.textContent = d.error; }
    else if (d.result) { line.className = "status-line " + (/не прошла/.test(d.result) ? "warn" : "ok"); line.textContent = "DNS: " + d.result; }
    else if (!s.status.can_control) { line.className = "status-line warn"; line.textContent = "Нужны права администратора, чтобы менять DNS. Запустите ZapTune от имени администратора (или через ZapTune.exe)."; }
    else { line.className = "status-line"; line.textContent = "DNS пока не менялся через ZapTune. Текущие серверы адаптеров — справа."; }

    $("btn-dns-apply").disabled = !s.status.can_control || !!d.applying || ui.dnsBusy;
    $("btn-dns-apply").textContent = (d.applying || ui.dnsBusy) ? "Применяю…" : (rEnc.checked ? "Применить DoH" : "Применить DNS");
    $("btn-dns-restore").disabled = !s.status.can_control || !d.has_saved || !!d.applying || ui.dnsBusy;
    $("btn-dns-refresh").disabled = !!d.applying;

    // адаптеры
    const ad = d.adapters || [];
    $("dns-adapters-empty").hidden = ad.length > 0;
    const adSig = JSON.stringify(ad);
    if (adSig !== renderDns._adSig) {
      renderDns._adSig = adSig;
      $("dns-adapters-body").innerHTML = ad.map((a) => `<tr>
        <td><div class="cand-name">${esc(a.alias)}</div><div class="cand-preset">${esc(a.description || "")}</div></td>
        <td>${esc((a.v4 || []).join(", ") || "—")} ${a.dhcp4 ? `<span class="tag">DHCP</span>` : ""}</td>
        <td>${esc((a.v6 || []).join(", ") || "—")} ${a.dhcp6 && (a.v6 || []).length ? `<span class="tag">DHCP</span>` : ""}</td>
      </tr>`).join("");
    }
    const chk = $("dns-check-tag");
    if (d.check_ms != null) { chk.className = "tag ok"; chk.textContent = `резолв ${d.check_ms} мс`; }
    else { chk.className = "tag bad"; chk.textContent = "резолв не проходит"; }

    // dnscrypt
    const dtag = $("dns-doh-tag");
    if (dn.running) { dtag.className = "tag ok"; dtag.textContent = "работает" + (dn.provider ? " · " + dn.provider : ""); }
    else { dtag.className = "tag"; dtag.textContent = "остановлен"; }
    $("dns-doh-sub").textContent = dn.exe_present ? "локальный dnscrypt-proxy на 127.0.0.1:53 / [::1]:53" : "dnscrypt-proxy.exe не найден в папке zapret\\exe";
    const logTxt = (dn.log_tail || []).join("\n") || "журнал пуст";
    const logEl = $("dns-doh-log");
    if (logEl.textContent !== logTxt) { logEl.textContent = logTxt; logEl.scrollTop = logEl.scrollHeight; }
  }

  /* ------------------------------ TELEGRAM ------------------------------ */
  function renderTg(s) {
    const t = s.tgproxy || {};
    const cfg = t.config || {};
    const running = !!t.running, starting = !!t.starting;

    const tag = $("tg-state-tag");
    if (running) { tag.className = "tag ok"; tag.textContent = "работает"; }
    else if (starting) { tag.className = "tag warn"; tag.textContent = "запуск…"; }
    else if (t.error) { tag.className = "tag bad"; tag.textContent = "ошибка"; }
    else { tag.className = "tag"; tag.textContent = "остановлен"; }
    $("tg-engine").textContent = t.engine || "Flowseal tg-ws-proxy";

    const line = $("tg-status-line");
    if (running) {
      line.className = "status-line ok";
      line.textContent = `Прокси работает на ${cfg.host || "127.0.0.1"}:${cfg.port || 1353}. Ссылка ниже готова — откройте её в Telegram или скопируйте на телефон.`;
    } else if (starting) {
      line.className = "status-line warn"; line.textContent = "Запуск прокси…";
    } else if (t.error) {
      line.className = "status-line bad"; line.textContent = t.error;
    } else if (t.port_busy) {
      line.className = "status-line warn";
      line.textContent = `Порт ${cfg.port || 1353} занят — вероятно, работает официальный Zapret GUI со своим Telegram-прокси. Закройте его (кнопка «Закрыть официальный Zapret» в настройках или запуск автоподбора) либо смените порт.`;
    } else {
      line.className = "status-line"; line.textContent = "Прокси не запущен.";
    }

    $("btn-tg-start").hidden = running || starting;
    $("btn-tg-stop").hidden = !(running || starting);
    $("btn-tg-start").disabled = t.available === false || ui.tgBusy || !s.status.can_control;
    $("btn-tg-start").title = t.available === false ? "Модуль tg-ws-proxy недоступен" : "";
    $("btn-tg-stop").disabled = ui.tgBusy;

    const linkEl = $("tg-link");
    if (document.activeElement !== linkEl) linkEl.value = t.link || "";
    $("tg-listen").textContent = `${cfg.host || "127.0.0.1"}:${cfg.port || 1353}`;
    $("tg-uptime").textContent = running && t.uptime != null ? fmtDur(t.uptime) : "—";
    $("tg-autostart-label").textContent = cfg.auto_start ? "включён" : "выключен";
    $("btn-tg-copy").disabled = !t.link;
    $("btn-tg-open").disabled = !t.link || !running;

    // форма
    if (!ui.tgDirty) {
      const setVal = (id, v) => { const el = $(id); if (document.activeElement !== el) el.value = v == null ? "" : String(v); };
      setVal("tg-port", cfg.port || 1353);
      setVal("tg-host", cfg.host || "127.0.0.1");
      setVal("tg-secret", cfg.secret || "");
      setVal("tg-pool", cfg.pool_size ?? 4);
      setVal("tg-buf", cfg.buffer_kb ?? 256);
      setVal("tg-ftls", cfg.fake_tls_domain || "");
      $("tg-cfproxy").checked = !!cfg.cfproxy;
      $("tg-h2").checked = !!cfg.h2;
      $("tg-auto").checked = !!cfg.auto_start;
      if ($("tg-host").value !== (cfg.host || "127.0.0.1")) $("tg-host").value = cfg.host || "127.0.0.1";
    }
    $("tg-cfproxy-label").textContent = $("tg-cfproxy").checked ? "включён" : "выключен";
    $("tg-h2-label").textContent = $("tg-h2").checked ? "включён" : "выключен";
    $("tg-auto-label").textContent = $("tg-auto").checked ? "включён" : "выключен";
    $("btn-tg-save").disabled = ui.tgBusy;

    const logTxt = (t.log_tail || []).join("\n") || "журнал пуст";
    const logEl = $("tg-log");
    if (logEl.textContent !== logTxt) { logEl.textContent = logTxt; logEl.scrollTop = logEl.scrollHeight; }
  }

  /* ------------------------------ WARP ------------------------------ */
  const WARP_STATUS = {
    Connected: ["подключён", "ok"], Connecting: ["подключается…", "warn"], Disconnecting: ["отключается…", "warn"],
    Disconnected: ["отключён", ""], not_installed: ["не установлен", "bad"], unknown: ["неизвестно", "warn"],
  };

  function warpNormApp(raw) {
    let name = String(raw || "").trim().replace(/^"|"$/g, "");
    name = name.replace(/\\/g, "/").split("/").pop();
    if (!name || name.length > 120) return "";
    if (!/\.exe$/i.test(name)) name += ".exe";
    return name;
  }

  async function warpLoadProcs(force = false) {
    ui.warpProcsLoading = true;
    try {
      const r = await fetch("/api/warp/processes", { cache: "no-store" });
      const j = await r.json();
      if (j.ok) ui.warpProcs = j.processes || [];
    } catch (e) { /* нет связи — оставляем прежний список */ }
    ui.warpProcsLoading = false;
    if (ui.snap && ui.page === "warp") renderWarp(ui.snap);
  }

  function renderWarp(s) {
    const w = s.warp || {};
    const official = w.official || {};
    const cfg = w.config || {};
    const split = w.split || {};
    const comp = w.components || {};
    if (!ui.warpDraft) {
      ui.warpDraft = { apps: [...(cfg.apps || [])], mode: cfg.mode || "include", auto_start: !!cfg.auto_start,
                       provider: cfg.provider || "warp" };
    }
    const draft = ui.warpDraft;
    const can = !!s.status.can_control;

    // ---- официальный клиент ----
    const stKey = String(official.status || "unknown");
    const stMap = WARP_STATUS[stKey] || [stKey, "warn"];
    const otag = $("warp-official-tag");
    otag.className = "tag " + stMap[1];
    otag.textContent = stMap[0];
    $("warp-official-status").textContent = `${stKey}${official.checked_at ? " · проверено " + fmtTime(official.checked_at) : ""}`;
    $("warp-official-mode").textContent = official.mode || "—";
    $("warp-official-cli").textContent = comp.warp_cli ? "найден (warp-cli)" : "не найден";
    const oline = $("warp-official-line");
    if (!comp.warp_cli) {
      oline.className = "status-line warn";
      oline.textContent = "Cloudflare WARP не установлен — доступен только раздельный туннель через sing-box.";
    } else if (official.error) {
      oline.className = "status-line warn";
      oline.textContent = "warp-cli: " + official.error;
    } else if (/^connected$/i.test(stKey)) {
      oline.className = "status-line ok";
      oline.textContent = "Официальный WARP подключён — весь трафик системы идёт через Cloudflare WARP.";
    } else if (/^connect/i.test(stKey)) {
      oline.className = "status-line warn";
      oline.textContent = "WARP подключается…";
    } else {
      oline.className = "status-line";
      oline.textContent = "Официальный WARP отключён. Подключение направит через WARP весь трафик (без выбора приложений).";
    }
    const connected = /^connected$/i.test(stKey) || /^connecting$/i.test(stKey);
    $("btn-warp-connect").disabled = !comp.warp_cli || connected || ui.warpBusy;
    $("btn-warp-disconnect").disabled = !comp.warp_cli || !connected || ui.warpBusy;

    // ---- раздельный туннель ----
    const stag = $("warp-split-tag");
    if (split.running) { stag.className = "tag ok"; stag.textContent = "работает"; }
    else if (split.error) { stag.className = "tag bad"; stag.textContent = "ошибка"; }
    else { stag.className = "tag"; stag.textContent = "остановлен"; }
    $("warp-comp-singbox").textContent = comp.singbox_ready ? `sing-box ${comp.singbox_version || ""} готов` : (comp.singbox ? "не подготовлен" : "не установлен");
    $("warp-comp-wintun").textContent = comp.wintun ? "найден" : "не найден";
    $("warp-split-uptime").textContent = split.running && split.uptime != null ? fmtDur(split.uptime) : "—";
    $("btn-warp-install").hidden = !!comp.singbox_ready;
    $("btn-warp-install").disabled = ui.warpBusy;
    const sline = $("warp-split-line");
    if (split.running) {
      sline.className = "status-line ok";
      sline.textContent = (draft.mode === "include"
        ? "Через WARP идут только выбранные приложения: " : "Через WARP идут все приложения, кроме выбранных: ")
        + (draft.apps.join(", ") || "—");
    } else if (split.error) {
      sline.className = "status-line bad"; sline.textContent = split.error;
    } else if (!comp.singbox_ready) {
      sline.className = "status-line warn";
      sline.textContent = "Компонент sing-box не установлен. Нажмите «Установить компонент sing-box» — ZapTune скачает его с GitHub (~14 МБ) и возьмёт wintun.dll из установленного Cloudflare WARP.";
    } else if (!can) {
      sline.className = "status-line warn";
      sline.textContent = "Нужны права администратора: TUN-интерфейс для раздельного туннеля создаётся только с правами администратора.";
    } else {
      sline.className = "status-line";
      sline.textContent = "Раздельный туннель остановлен. Выберите приложения и режим, затем нажмите «Запустить раздельный туннель».";
    }

    // ---- форма ----
    const provSel = $("warp-provider");
    if (!draft.provider) draft.provider = cfg.provider || "warp";
    if (provSel.value !== draft.provider) provSel.value = draft.provider;
    provSel.disabled = ui.warpBusy;
    const modeSel = $("warp-mode");
    if (modeSel.value !== draft.mode) modeSel.value = draft.mode;
    $("warp-auto").checked = !!draft.auto_start;
    $("warp-auto-label").textContent = draft.auto_start ? "автозапуск с ZapTune" : "автозапуск выключен";
    const appsEl = $("warp-apps");
    const appsSig = draft.apps.join("|");
    if (appsSig !== ui.warpAppsSig) {
      ui.warpAppsSig = appsSig;
      appsEl.innerHTML = draft.apps.length
        ? draft.apps.map((a) => `<span class="app-tag">${esc(a)}<button type="button" data-warp-remove="${esc(a)}" title="Убрать">×</button></span>`).join("")
        : `<span class="muted">Пока ничего не выбрано</span>`;
    }
    const sel = $("warp-proc-select");
    const procs = ui.warpProcs || [];
    const selSig = JSON.stringify([procs.map((p) => [p.name, p.path]), draft.apps]);
    if (selSig !== ui.warpSelSig) {
      ui.warpSelSig = selSig;
      const chosen = new Set(draft.apps.map((x) => x.toLowerCase()));
      const opts = procs.filter((p) => !chosen.has(String(p.name).toLowerCase()));
      const prevSel = new Set([...sel.selectedOptions].map((o) => o.value));
      sel.innerHTML = opts.length
        ? opts.map((p) => `<option value="${esc(p.name)}"${prevSel.has(p.name) ? " selected" : ""}>${esc(p.name)}${p.count > 1 ? " ×" + p.count : ""} — ${esc(p.path)}</option>`).join("")
        : `<option disabled>нет доступных процессов — нажмите «Обновить список»</option>`;
    }
    $("warp-mode").disabled = ui.warpBusy;
    $("warp-auto").disabled = ui.warpBusy;
    $("warp-manual").disabled = ui.warpBusy;
    $("btn-warp-add-proc").disabled = ui.warpBusy || !procs.length;
    $("btn-warp-add-manual").disabled = ui.warpBusy;
    $("btn-warp-scan").disabled = ui.warpBusy;
    $("btn-warp-install").disabled = ui.warpBusy;
    $("btn-warp-start").hidden = !!split.running;
    $("btn-warp-stop").hidden = !split.running;
    $("btn-warp-start").disabled = ui.warpBusy || !comp.singbox_ready || !can || !draft.apps.length;
    $("btn-warp-stop").disabled = ui.warpBusy;
    $("btn-warp-start").title = !draft.apps.length ? "Сначала выберите хотя бы одно приложение" : (!can ? "Нужны права администратора" : "");
    $("btn-warp-scan").textContent = ui.warpProcsLoading ? "Сканирую…" : "Обновить список";

    const logTxt = (w.log_tail || []).join("\n") || "журнал пуст";
    const logEl = $("warp-log");
    if (logEl.textContent !== logTxt) { logEl.textContent = logTxt; logEl.scrollTop = logEl.scrollHeight; }
    $("warp-log-sub").textContent = w.work_dir ? w.work_dir + "\\singbox.log" : "warp\\singbox.log";
    renderAmnezia(s, draft);
  }

  function renderAmnezia(s, draft) {
    const w = s.warp || {};
    const am = w.amnezia || { profiles: [], active: "" };
    const profs = am.profiles || [];
    const can = !!s.status.can_control;
    const comp = w.components || {};
    const split = w.split || {};
    const prov = draft.provider || "warp";
    $("amnezia-count").textContent = String(profs.length);
    $("amnezia-empty").hidden = profs.length > 0;
    $("amnezia-file").disabled = !can || ui.amneziaBusy;
    $("btn-amnezia-upload").disabled = !can || ui.amneziaBusy;
    $("btn-amnezia-upload").textContent = ui.amneziaBusy ? "…" : "Загрузить .conf";
    $("btn-warp-check").disabled = ui.amneziaBusy || !comp.singbox_ready || (prov === "amnezia" && !profs.length);
    const line = $("amnezia-line");
    const active = profs.find((p) => p && p.active);
    if (prov !== "amnezia") {
      line.className = "status-line";
      line.textContent = "Сейчас выбран источник «Авто-WARP Cloudflare». Чтобы использовать свой .conf, переключите «Источник VPN» выше на «Amnezia / WireGuard» и нажмите «Сохранить и перезапустить» (если туннель уже работает).";
    } else if (!profs.length) {
      line.className = "status-line warn";
      line.textContent = "Загрузите .conf (Amnezia VPN → протокол WireGuard). Если конфиг перестанет работать — загрузите следующий и нажмите «Использовать».";
    } else if (active) {
      const run = !!split.running;
      line.className = "status-line " + (run ? "ok" : "");
      line.textContent = `Активный конфиг: ${active.name} (${active.endpoint || "endpoint не указан"})` +
        (run ? " — туннель работает на нём." : ". Нажмите «Запустить раздельный туннель» или «Проверить соединение».");
    } else {
      line.className = "status-line warn";
      line.textContent = "Выберите конфиг кнопкой «Использовать».";
    }
    const sig = JSON.stringify([profs, !!split.running, prov, ui.amneziaBusy]);
    if (sig === ui.amneziaSig) return;
    ui.amneziaSig = sig;
    $("amnezia-list").innerHTML = profs.map((p) => {
      const st = p.active ? `<span class="tag ok">активен</span>` : `<span class="tag">резерв</span>`;
      const warn = p.warning ? `<div class="cand-preset" style="color:var(--warn)">есть параметры AmneziaWG — sing-box их не применяет</div>` : "";
      return `<tr>
        <td><div class="cand-name">${esc(p.name)} ${st}</div>${warn}</td>
        <td>${esc(p.endpoint || "—")}</td>
        <td>${p.added_at ? fmtDate(p.added_at) : "—"}</td>
        <td style="white-space:nowrap">
          <button class="btn tiny ${p.active ? "" : "primary"}" data-amz-select="${esc(p.id)}" ${(p.active || ui.amneziaBusy) ? "disabled" : ""}>Использовать</button>
          <button class="btn tiny" data-amz-check="${esc(p.id)}" ${ui.amneziaBusy ? "disabled" : ""}>Проверить</button>
          <button class="btn tiny danger-ghost" data-amz-remove="${esc(p.id)}" ${ui.amneziaBusy ? "disabled" : ""}>Удалить</button>
        </td>
      </tr>`;
    }).join("");
  }

  /* ------------------------------ settings ------------------------------ */
  let settingsSig = "";
  function renderSettings(s) {
    $("set-zapret-dir").textContent = s.meta.zapret_dir || "—";
    $("set-data-dir").textContent = s.meta.data_dir || "—";
    $("set-admin").textContent = s.status.admin ? "да" : "нет";
    $("set-sim").textContent = s.meta.simulate ? "симуляция" : "боевой";
    $("set-version").textContent = "v" + s.meta.version;
    $("set-pid").textContent = s.status.winws2_pid || "—";
    const pf = s.perf || {};
    $("set-perf-mem").textContent = pf.rss_mb != null ? `${pf.rss_mb} МБ ОЗУ · ${pf.threads ?? "—"} потоков` : "—";
    $("set-perf-cpu").textContent = pf.proc_cpu != null ? `${pf.proc_cpu}% процесса · ${pf.sys_cpu ?? 0}% системы` : "—";
    $("btn-kill-official").disabled = !!s.meta.simulate || !s.status.admin;
    $("btn-kill-official").title = s.meta.simulate ? "Недоступно в симуляции" : "Закрывает Zapret.exe и его winws2, чтобы ZapTune мог управлять winws2";

    // автозагрузка
    const au = s.autostart || {};
    const auToggle = $("autostart-toggle");
    auToggle.checked = !!au.exists;
    auToggle.disabled = !au.supported || !s.status.can_control || !!ui.autoBusy;
    const auTag = $("autostart-tag");
    if (au.exists) { auTag.className = "tag ok"; auTag.textContent = "включена"; }
    else { auTag.className = "tag"; auTag.textContent = "выключена"; }
    $("autostart-cmd").textContent = au.command || (au.supported ? "—" : (au.error || "планировщик недоступен"));

    // аналитика (анонимная, только по согласию)
    const an = s.analytics || {};
    const anConsent = an.consent || "unknown";
    const anToggle = $("analytics-toggle");
    if (anToggle) {
      anToggle.checked = anConsent === "on";
      anToggle.disabled = !s.status.can_control || !!ui.anBusy;
      const anTag = $("analytics-tag");
      if (anConsent === "on") { anTag.className = "tag ok"; anTag.textContent = "включена"; }
      else if (anConsent === "off") { anTag.className = "tag"; anTag.textContent = "выключена"; }
      else { anTag.className = "tag accent"; anTag.textContent = "не спрашивали"; }
      $("analytics-prompt-row").hidden = anConsent !== "unknown";
      let stxt = `ожидает ${an.queued || 0} · отправлено ${an.sent_events || 0}`;
      if (an.last_sent) stxt += ` · последняя отправка ${fmtTime(an.last_sent)}`;
      if (anConsent === "on" && !an.endpoint_set) stxt += " · адрес коллектора не настроен (события ждут)";
      if (anConsent === "on" && an.endpoint_host) stxt += ` · коллектор: ${an.endpoint_host}`;
      if (an.last_error) stxt += ` · ошибка: ${an.last_error}`;
      $("analytics-status").textContent = stxt;
      $("analytics-install-id").textContent = an.install_id ? `ID установки: ${an.install_id}` : "";
      $("btn-analytics-flush").disabled = anConsent !== "on" || !an.endpoint_set || !(an.queued > 0) || !!ui.anBusy;
    }

    // движок и автозапуск запрета
    const engSel = $("set-engine");
    const mode = s.settings.engine_mode || "winws2";
    if (!ui.engineBusy && engSel.value !== mode) engSel.value = mode;
    const etag = $("set-engine-tag");
    etag.textContent = mode === "orchestrator" ? "Оркестратор Zapret" : "winws2";
    etag.className = "tag " + (mode === "orchestrator" ? "ok" : "accent");
    engSel.disabled = !s.status.can_control || !!ui.engineBusy;
    const aa = $("set-auto-apply");
    aa.checked = s.settings.auto_apply_on_start !== false;
    $("set-auto-apply-label").textContent = aa.checked ? "включён" : "выключен";
    aa.disabled = !s.status.can_control;

    // обновления + самообновление
    const upd = s.update || {};
    const prog = upd.progress || {};
    $("update-repo").textContent = upd.repo ? `Репозиторий обновлений: github.com/${upd.repo}` : "Репозиторий обновлений не настроен (updater.py: GITHUB_REPO)";
    const info = ui.updateInfo || upd.last || null;
    const installing = !!prog.running;
    const urow = $("update-row");
    const pwrap = $("update-progress-wrap");
    const ib = $("btn-update-install");
    if (info || prog.error || prog.message) {
      urow.hidden = false;
      const canInstall = !!(info && info.available && upd.install_supported && !installing);
      ib.hidden = !canInstall;
      if (canInstall) ib.textContent = `Обновить до ${info.latest || ""}`.trim();
      ib.disabled = installing;
      const ub = $("btn-update-open");
      ub.hidden = installing || !(info && info.available && info.url);
      ub.dataset.url = (info && info.url) || "";
      let msg = (info && info.message) || "";
      if (prog.error) msg = "Ошибка обновления: " + prog.error;
      else if (prog.stage === "done" && prog.message) msg = prog.message;
      else if (installing) msg = prog.stage || "Обновление…";
      $("update-result").textContent = msg || "—";
    } else {
      urow.hidden = true;
      ib.hidden = true;
    }
    if (installing) {
      pwrap.hidden = false;
      const pct = clamp(Number(prog.percent) || 0, 0, 100);
      $("update-progress-bar").style.width = pct + "%";
      const dl = prog.total ? ` · ${(prog.downloaded / 1048576).toFixed(1)} / ${(prog.total / 1048576).toFixed(1)} МБ` : "";
      $("update-progress-text").textContent = (prog.stage || "Обновление…") + dl;
    } else {
      pwrap.hidden = true;
    }
    if (prog.error && ui.updateErrShown !== prog.error) { ui.updateErrShown = prog.error; toast("Обновление: " + prog.error, "err"); }
    if (prog.stage === "done" && prog.message && ui.updateDoneShown !== prog.message) { ui.updateDoneShown = prog.message; toast(prog.message, "ok"); }
    $("btn-update-check").disabled = !!ui.updateBusy || installing;
    $("btn-update-check").textContent = ui.updateBusy ? "Проверяю…" : "Проверить обновления";

    const cands = s.candidates || [];
    $("set-cand-count").textContent = String(cands.length);
    const sig = JSON.stringify(cands.map((c) => [c.id, c.name, c.preset, c.source])) + "|" + s.status.active_id;
    if (sig === settingsSig) return;
    settingsSig = sig;
    $("set-candidates").innerHTML = cands.map((c, i) => `<div class="cand-item">
      <span class="cand-idx">${i + 1}</span>
      <div class="cand-main">
        <div class="cand-name">${esc(c.name)} ${candTag(c.source)} ${c.id === s.status.active_id ? `<span class="tag ok">активна</span>` : ""}</div>
        <div class="cand-file">${esc(c.preset || "")}</div>
      </div>
    </div>`).join("");
  }

  /* ------------------------------ render all ------------------------------ */
  function renderAll(s) {
    renderHeader(s);
    if (ui.page === "overview") renderOverview(s);
    else if (ui.page === "tune") renderTune(s);
    else if (ui.page === "monitor") renderMonitor(s);
    else if (ui.page === "diag") renderDiag(s);
    else if (ui.page === "dns") renderDns(s);
    else if (ui.page === "tg") renderTg(s);
    else if (ui.page === "warp") renderWarp(s);
    else if (ui.page === "settings") renderSettings(s);

    // уведомление о завершении подбора
    if (ui.prev.tuning && !s.tuning.running) {
      if (s.tuning.cancelled) toast("Подбор отменён — возвращена прежняя стратегия");
      else if (s.tuning.best_id) {
        const best = (s.tuning.results || []).find((r) => r.id === s.tuning.best_id);
        toast(`Подбор завершён. Лучшая стратегия: «${best ? best.name : candName(s, s.tuning.best_id)}» (оценка ${best ? best.score : "—"}). Применена и поставлена на контроль.`, "ok");
      } else toast("Ни одна стратегия не прошла проверку", "err");
    }
    ui.prev.tuning = !!s.tuning.running;
  }

  async function refresh(force = false) {
    if (ui.fetching && !force) return;
    if (!force && document.hidden) return;  // окно свёрнуто — не тратим ресурсы на опрос
    ui.fetching = true;
    try {
      const r = await fetch("/api/state", { cache: "no-store" });
      if (!r.ok) throw new Error("HTTP " + r.status);
      const s = await r.json();
      ui.snap = s;
      renderAll(s);
      // во время самообновления опрашиваем чаще, чтобы показывать прогресс
      clearTimeout(ui.fastTimer);
      if (s.update && s.update.progress && s.update.progress.running) {
        ui.fastTimer = setTimeout(() => {
          if (ui.snap && ui.snap.update && ui.snap.update.progress && ui.snap.update.progress.running) refresh(true);
        }, 600);
      }
    } catch (e) {
      const chip = $("status-chip");
      chip.className = "status-chip bad";
      $("status-text").textContent = "нет связи с ZapTune";
    } finally {
      ui.fetching = false;
    }
  }

  /* ------------------------------ events ------------------------------ */
  function init() {
    document.querySelectorAll(".nav-item").forEach((b) => b.addEventListener("click", () => setPage(b.dataset.page)));
    window.addEventListener("hashchange", () => {
      const p = (location.hash || "#overview").slice(1);
      if (p !== ui.page) setPage(p);
    });

    $("btn-refresh").addEventListener("click", async () => {
      const b = $("btn-refresh");
      b.classList.add("spin");
      await refresh(true);
      setTimeout(() => b.classList.remove("spin"), 450);
    });

    const toggleTune = async () => {
      const s = ui.snap;
      if (!s) return;
      if (s.tuning.running) {
        if ((await api("/api/tune/stop")).ok) toast("Останавливаю подбор…");
      } else {
        if (!voiceConfirm()) return;
        if ((await api("/api/tune/start")).ok) { toast("Автоподбор запущен: проверка займёт несколько минут"); setPage("tune"); }
      }
      refresh(true);
    };
    $("btn-tune-main").addEventListener("click", toggleTune);
    $("btn-tune-start").addEventListener("click", toggleTune);
    $("btn-tune-stop").addEventListener("click", toggleTune);

    const runDiag = async () => {
      if ((await api("/api/diagnose")).ok) toast("Диагностика запущена");
      refresh(true);
    };
    $("btn-diag-main").addEventListener("click", runDiag);
    $("btn-diag-run").addEventListener("click", runDiag);
    $("btn-diag-mon").addEventListener("click", runDiag);
    const openLogsBtn = $("btn-orch-open-logs");
    if (openLogsBtn) openLogsBtn.addEventListener("click", async () => {
      const j = await api("/api/open_logs");
      if (!j.ok) toast(j.error || "Не удалось открыть папку логов", "err");
    });

    $("btn-sim-degrade").addEventListener("click", async () => {
      const j = await api("/api/sim/degrade");
      if (j.ok) toast(j.degrade ? "Симуляция: голосовой UDP «сломан», следим за мониторингом" : "Симуляция: сбой убран", "ok");
    });

    $("tune-results").addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button[data-apply]");
      if (!btn) return;
      const id = btn.dataset.apply;
      if (!voiceConfirm()) return;
      btn.disabled = true;
      const j = await api("/api/apply", { id });
      if (j.ok) toast(`Стратегия «${candName(ui.snap, id)}» применена`, "ok");
      refresh(true);
    });

    // ручной выбор любого пресета-кандидата
    $("tune-all-cands").addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button[data-apply-cand]");
      if (!btn) return;
      const id = btn.dataset.applyCand;
      if (!voiceConfirm()) return;
      btn.disabled = true;
      const j = await api("/api/apply", { id });
      if (j.ok) toast(`Стратегия «${candName(ui.snap, id)}» применена вручную`, "ok");
      refresh(true);
    });

    // per-host оркестратор
    $("btn-orch-host-tune").addEventListener("click", async () => {
      const host = $("orch-host-input").value.trim();
      const port = parseInt($("orch-host-port").value, 10) || 443;
      if (!host) { toast("Укажите домен или IP, например rutracker.org", "err"); return; }
      if (!voiceConfirm()) return;
      ui.orchHostBusy = true;
      const j = await api("/api/orch/host/tune", { host, port });
      ui.orchHostBusy = false;
      if (j.ok) {
        toast(`Подбор для ${host} запущен — проверяется только этот хост`, "ok");
        $("orch-host-input").value = "";
      }
      refresh(true);
    });
    $("orch-host-input").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") { ev.preventDefault(); $("btn-orch-host-tune").click(); }
    });
    $("btn-orch-host-cancel").addEventListener("click", async () => {
      const j = await api("/api/orch/host/cancel");
      if (j.ok) toast("Отмена подбора для хоста…");
      refresh(true);
    });
    $("orch-hosts").addEventListener("click", async (ev) => {
      const cb = ev.target.closest("button[data-orch-check]");
      const rb = ev.target.closest("button[data-orch-remove]");
      if (cb) {
        const host = cb.dataset.orchCheck;
        cb.disabled = true;
        const j = await api("/api/orch/host/check", { host });
        if (j.ok) toast(`Хост ${host} отвечает через своё правило`, "ok");
        refresh(true);
      } else if (rb) {
        const host = rb.dataset.orchRemove;
        if (!confirm(`Удалить per-host правило для ${host}? Трафик к нему снова пойдёт через базовую стратегию.`)) return;
        const j = await api("/api/orch/host/remove", { host });
        if (j.ok) toast(`Правило для ${host} удалено`, "ok");
        refresh(true);
      }
    });

    const onSetting = async (patch) => { await api("/api/settings", patch); refresh(true); };
    $("mon-enabled").addEventListener("change", (e) => onSetting({ monitor_enabled: e.target.checked }));
    $("mon-autoretime").addEventListener("change", (e) => onSetting({ auto_retune: e.target.checked }));
    $("mon-interval").addEventListener("change", (e) => onSetting({ monitor_interval: parseInt(e.target.value, 10) || 45 }));

    // ---- DNS ----
    $("dns-provider").addEventListener("change", () => { ui.dnsDirty = true; });
    $("dns-custom").addEventListener("input", () => { ui.dnsDirty = true; });
    $("dns-encrypted").addEventListener("change", () => { ui.dnsDirty = true; });
    $("dns-auto").addEventListener("change", async (e) => {
      await api("/api/dns/config", { auto_apply: e.target.checked });
      refresh(true);
    });
    $("btn-dns-refresh").addEventListener("click", async () => {
      const j = await api("/api/dns/refresh");
      if (j.ok) toast("DNS-адаптеры обновлены");
      refresh(true);
    });
    $("btn-dns-apply").addEventListener("click", async () => {
      const prov = $("dns-provider").value;
      const custom = $("dns-custom").value.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);
      const enc = $("dns-encrypted").checked && !$("dns-encrypted").disabled;
      if (prov === "__custom__" && !custom.length) { toast("Укажите хотя бы один DNS-сервер", "err"); return; }
      if (enc && !confirm("Включить шифрованный DNS (DoH)?\n\nZapTune запустит локальный dnscrypt-proxy и пропишет адаптерам 127.0.0.1 / ::1. При закрытии ZapTune прежние DNS будут восстановлены.")) return;
      ui.dnsBusy = true;
      if (ui.snap) renderDns(ui.snap);
      const j = await api("/api/dns/apply", {
        provider: prov, custom_servers: custom, encrypted: enc,
      });
      ui.dnsBusy = false;
      if (j.ok) { ui.dnsDirty = false; toast(enc ? "Шифрованный DNS (DoH) применён и сохранён — будет применяться при запуске" : "DNS применён и сохранён — будет применяться при запуске", "ok"); }
      refresh(true);
    });
    $("btn-dns-restore").addEventListener("click", async () => {
      if (!confirm("Вернуть прежние настройки DNS для всех изменённых адаптеров?")) return;
      ui.dnsBusy = true;
      if (ui.snap) renderDns(ui.snap);
      const j = await api("/api/dns/restore");
      ui.dnsBusy = false;
      if (j.ok) { ui.dnsDirty = false; toast("Прежние DNS восстановлены", "ok"); }
      refresh(true);
    });

    // ---- Telegram ----
    ["tg-port", "tg-host", "tg-secret", "tg-pool", "tg-buf", "tg-ftls", "tg-cfproxy", "tg-h2", "tg-auto"].forEach((id) => {
      $(id).addEventListener("input", () => { ui.tgDirty = true; });
      $(id).addEventListener("change", () => { ui.tgDirty = true; });
    });
    $("btn-tg-start").addEventListener("click", async () => {
      ui.tgBusy = true;
      if (ui.snap) renderTg(ui.snap);
      const j = await api("/api/tgproxy/start");
      ui.tgBusy = false;
      if (j.ok) toast("Telegram-прокси запущен", "ok");
      refresh(true);
    });
    $("btn-tg-stop").addEventListener("click", async () => {
      ui.tgBusy = true;
      const j = await api("/api/tgproxy/stop");
      ui.tgBusy = false;
      if (j.ok) toast("Telegram-прокси остановлен");
      refresh(true);
    });
    $("btn-tg-new-secret").addEventListener("click", async () => {
      if (!confirm("Сгенерировать новый секрет? Старая ссылка перестанет работать. Если прокси запущен, перезапустите его.")) return;
      const j = await api("/api/tgproxy/secret");
      if (j.ok) { ui.tgDirty = false; toast("Новый секрет сохранён", "ok"); refresh(true); }
    });
    $("btn-tg-save").addEventListener("click", async () => {
      const port = parseInt($("tg-port").value, 10);
      if (!(port >= 1024 && port <= 65535)) { toast("Порт должен быть в диапазоне 1024–65535", "err"); return; }
      const body = {
        port,
        host: $("tg-host").value,
        secret: $("tg-secret").value.trim(),
        pool_size: parseInt($("tg-pool").value, 10),
        buffer_kb: parseInt($("tg-buf").value, 10),
        cfproxy: $("tg-cfproxy").checked,
        h2: $("tg-h2").checked,
        auto_start: $("tg-auto").checked,
        fake_tls_domain: $("tg-ftls").value.trim(),
      };
      if (Number.isNaN(body.pool_size)) body.pool_size = 4;
      if (Number.isNaN(body.buffer_kb)) body.buffer_kb = 256;
      const wasRunning = !!(ui.snap && ui.snap.tgproxy && ui.snap.tgproxy.running);
      ui.tgBusy = true;
      const j = await api("/api/tgproxy/config", body);
      if (j.ok) {
        ui.tgDirty = false;
        if (wasRunning) {
          await api("/api/tgproxy/stop");
          const r = await api("/api/tgproxy/start");
          if (r.ok) toast("Настройки сохранены, прокси перезапущен", "ok");
        } else {
          toast("Настройки сохранены", "ok");
        }
      }
      ui.tgBusy = false;
      refresh(true);
    });
    $("btn-tg-copy").addEventListener("click", async () => {
      const link = $("tg-link").value || "";
      if (!link) return;
      try { await navigator.clipboard.writeText(link); toast("Ссылка скопирована", "ok"); }
      catch (e) {
        const el = $("tg-link"); el.focus(); el.select();
        try { document.execCommand("copy"); toast("Ссылка скопирована", "ok"); }
        catch (e2) { toast("Не удалось скопировать — выделите ссылку вручную", "err"); }
      }
    });
    $("btn-tg-open").addEventListener("click", () => {
      const link = $("tg-link").value || "";
      if (!link) return;
      try { window.location.href = link; } catch (e) { toast("Не удалось открыть Telegram: " + e, "err"); }
    });

    // ---- Автозагрузка ----
    $("autostart-toggle").addEventListener("change", async (e) => {
      const want = e.target.checked;
      ui.autoBusy = true;
      const j = await api("/api/autostart", { enabled: want });
      ui.autoBusy = false;
      if (j.ok) toast(want ? "Автозагрузка включена: ZapTune будет запускаться при входе в Windows" : "Автозагрузка выключена", "ok");
      refresh(true);
    });

    // ---- Аналитика (анонимная, только по согласию) ----
    const setAnalytics = async (choice, msg) => {
      ui.anBusy = true;
      const j = await api("/api/analytics/consent", { choice });
      ui.anBusy = false;
      if (j.ok) toast(msg, "ok");
      else toast(j.error || "Не удалось изменить настройку аналитики", "err");
      refresh(true);
    };
    const anT = $("analytics-toggle");
    if (anT) anT.addEventListener("change", async (e) => {
      const on = e.target.checked;
      await setAnalytics(on ? "on" : "off", on ? "Аналитика включена: отправляются только обезличенные технические события" : "Аналитика выключена, накопленная очередь очищена");
    });
    const anYes = $("btn-analytics-yes");
    if (anYes) anYes.addEventListener("click", () => setAnalytics("on", "Спасибо! Анонимная аналитика включена"));
    const anNo = $("btn-analytics-no");
    if (anNo) anNo.addEventListener("click", () => setAnalytics("off", "Хорошо, аналитика выключена"));
    const anFl = $("btn-analytics-flush");
    if (anFl) anFl.addEventListener("click", async () => {
      ui.anBusy = true;
      const j = await api("/api/analytics/flush");
      ui.anBusy = false;
      toast(j.ok ? ("Аналитика: " + (j.message || "отправлено")) : ("Аналитика: " + (j.error || "не отправлено")), j.ok ? "ok" : "err");
      refresh(true);
    });

    // ---- движок, автозапуск запрета, обновления ----
    $("set-engine").addEventListener("change", async (e) => {
      const mode = e.target.value;
      ui.engineBusy = true;
      const j = await api("/api/settings", { engine_mode: mode });
      ui.engineBusy = false;
      if (j.ok) toast(mode === "orchestrator" ? "Движок: Оркестратор Zapret (официальный)" : "Движок: winws2", "ok");
      refresh(true);
    });
    $("set-auto-apply").addEventListener("change", async (e) => {
      const on = e.target.checked;
      const j = await api("/api/settings", { auto_apply_on_start: on });
      if (j.ok) toast(on ? "Автозапуск запрета при открытии ZapTune включён" : "Автозапуск запрета при открытии ZapTune выключен", "ok");
      refresh(true);
    });
    $("btn-update-check").addEventListener("click", async () => {
      if (ui.updateBusy) return;
      ui.updateBusy = true;
      if (ui.snap) renderSettings(ui.snap);
      try {
        const r = await fetch("/api/update/check", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
        const j = await r.json();
        if (j.ok && j.result) {
          ui.updateInfo = j.result;
          toast(j.result.message || "Проверка завершена", j.result.available ? "ok" : "");
        }
      } catch (e) {
        toast("Нет связи с ZapTune: " + e, "err");
      }
      ui.updateBusy = false;
      refresh(true);
    });
    $("btn-update-open").addEventListener("click", async (e) => {
      const url = e.currentTarget.dataset.url || "";
      if (url) await api("/api/open_update", { url });
    });
    $("btn-update-install").addEventListener("click", async () => {
      const s = ui.snap || {};
      const info = ui.updateInfo || (s.update && s.update.last) || null;
      if (!info || !info.available) return;
      if (!confirm(`Скачать обновление ${info.latest} (~80 МБ), установить и перезапустить ZapTune?\n\nПриложение закроется, установит новую версию и откроется снова. Настройки и данные сохранятся.`)) return;
      if (!voiceConfirm()) return;
      ui.updateErrShown = "";
      ui.updateDoneShown = "";
      const j = await api("/api/update/install", {});
      if (j.ok) toast("Скачиваю обновление…");
      refresh(true);
    });

    // ---- WARP ----
    const warpSave = async (silent = true) => {
      if (!ui.warpDraft) return { ok: true };
      const j = await api("/api/warp/config", ui.warpDraft);
      if (j.ok && !silent) toast("Настройки WARP сохранены", "ok");
      return j;
    };
    const warpAddApps = async (names) => {
      if (!ui.warpDraft) return;
      let added = 0;
      for (const raw of names) {
        const name = warpNormApp(raw);
        if (!name) continue;
        if (ui.warpDraft.apps.some((x) => x.toLowerCase() === name.toLowerCase())) continue;
        ui.warpDraft.apps.push(name);
        added += 1;
      }
      if (!added) { toast("Такое приложение уже выбрано или имя некорректно", "err"); return; }
      await warpSave();
      refresh(true);
    };
    $("warp-mode").addEventListener("change", async (e) => {
      if (!ui.warpDraft) return;
      ui.warpDraft.mode = e.target.value;
      await warpSave();
      refresh(true);
    });
    $("warp-auto").addEventListener("change", async (e) => {
      if (!ui.warpDraft) return;
      ui.warpDraft.auto_start = e.target.checked;
      await warpSave();
      refresh(true);
    });
    $("warp-apps").addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button[data-warp-remove]");
      if (!btn || !ui.warpDraft) return;
      const name = btn.dataset.warpRemove;
      ui.warpDraft.apps = ui.warpDraft.apps.filter((x) => x !== name);
      await warpSave();
      refresh(true);
    });
    $("btn-warp-add-proc").addEventListener("click", async () => {
      const sel = $("warp-proc-select");
      const names = [...sel.selectedOptions].map((o) => o.value).filter(Boolean);
      if (!names.length) { toast("Выберите один или несколько процессов в списке", "err"); return; }
      await warpAddApps(names);
    });
    $("btn-warp-add-manual").addEventListener("click", async () => {
      const inp = $("warp-manual");
      const name = warpNormApp(inp.value);
      if (!name) { toast("Укажите имя .exe, например Telegram.exe", "err"); return; }
      inp.value = "";
      await warpAddApps([name]);
    });
    $("warp-manual").addEventListener("keydown", (ev) => {
      if (ev.key === "Enter") { ev.preventDefault(); $("btn-warp-add-manual").click(); }
    });
    $("btn-warp-scan").addEventListener("click", () => warpLoadProcs(true));
    $("btn-warp-connect").addEventListener("click", async () => {
      ui.warpBusy = true;
      if (ui.snap) renderWarp(ui.snap);
      const j = await api("/api/warp/connect");
      ui.warpBusy = false;
      if (j.ok) toast("WARP: подключение запущено", "ok");
      refresh(true);
    });
    $("btn-warp-disconnect").addEventListener("click", async () => {
      ui.warpBusy = true;
      if (ui.snap) renderWarp(ui.snap);
      const j = await api("/api/warp/disconnect");
      ui.warpBusy = false;
      if (j.ok) toast("WARP отключён");
      refresh(true);
    });
    $("btn-warp-install").addEventListener("click", async () => {
      if (!confirm("Скачать sing-box 1.12.12 с GitHub (~14 МБ) для раздельного туннелирования по приложениям?")) return;
      ui.warpBusy = true;
      if (ui.snap) renderWarp(ui.snap);
      $("btn-warp-install").textContent = "Скачиваю sing-box…";
      const j = await api("/api/warp/install");
      $("btn-warp-install").textContent = "Установить компонент sing-box";
      ui.warpBusy = false;
      if (j.ok) toast("Компонент sing-box установлен", "ok");
      refresh(true);
    });
    $("btn-warp-start").addEventListener("click", async () => {
      if (!ui.warpDraft) return;
      ui.warpBusy = true;
      if (ui.snap) renderWarp(ui.snap);
      await warpSave();
      const j = await api("/api/warp/split/start");
      ui.warpBusy = false;
      if (j.ok) toast("Раздельный туннель WARP запущен", "ok");
      refresh(true);
    });
    $("btn-warp-stop").addEventListener("click", async () => {
      ui.warpBusy = true;
      if (ui.snap) renderWarp(ui.snap);
      const j = await api("/api/warp/split/stop");
      ui.warpBusy = false;
      if (j.ok) toast("Раздельный туннель WARP остановлен");
      refresh(true);
    });

    // ---- кнопка движка (запуск/остановка), защита звонков ----
    $("btn-engine").addEventListener("click", async () => {
      const s = ui.snap;
      if (!s) return;
      const off = !!s.status.engine_off || !s.status.winws2_running;
      if (!off && !confirm("Остановить движок? winws2 будет остановлен, обход блокировок перестанет работать до нажатия «Запустить движок» (фоновые проверки — на паузе).")) return;
      if (off && !voiceConfirm()) return;
      ui.engineBusy = true;
      renderHeader(s);
      const j = await api(off ? "/api/engine/start" : "/api/engine/stop");
      ui.engineBusy = false;
      if (j.ok) toast(off ? "Движок запущен" : "Движок остановлен", off ? "ok" : "");
      refresh(true);
    });
    $("mon-voice-guard").addEventListener("change", async (e) => {
      const on = e.target.checked;
      const j = await api("/api/settings", { voice_guard: on });
      if (j.ok) toast(on ? "Защита звонков Discord включена: автопереподборы не трогают winws2 во время звонка"
                        : "Защита звонков Discord выключена", "ok");
      refresh(true);
    });
    $("btn-sim-voice").addEventListener("click", async () => {
      const j = await api("/api/sim/voice");
      if (j.ok) toast(j.voice ? "Симуляция: звонок Discord активен — автопереподборы откладываются" : "Симуляция звонка убрана", "ok");
      refresh(true);
    });

    // ---- Amnezia / WireGuard .conf ----
    $("warp-provider").addEventListener("change", async (e) => {
      if (!ui.warpDraft) return;
      ui.warpDraft.provider = e.target.value;
      ui.warpBusy = true;
      await warpSave();
      const running = !!(ui.snap && ui.snap.warp && ui.snap.warp.split && ui.snap.warp.split.running);
      let msg = "Источник VPN: " + (ui.warpDraft.provider === "amnezia" ? "Amnezia / WireGuard .conf" : "Авто-WARP Cloudflare");
      if (running) {
        await api("/api/warp/split/stop");
        const r = await api("/api/warp/split/start");
        msg += r.ok ? " — туннель перезапущен" : "";
      }
      ui.warpBusy = false;
      toast(msg, "ok");
      refresh(true);
    });
    $("btn-amnezia-upload").addEventListener("click", async () => {
      const inp = $("amnezia-file");
      const f = inp.files && inp.files[0];
      if (!f) { toast("Выберите файл .conf", "err"); return; }
      if (f.size > 190000) { toast("Файл слишком большой для .conf", "err"); return; }
      let text = "";
      try { text = await f.text(); } catch (e) { toast("Не удалось прочитать файл: " + e, "err"); return; }
      ui.amneziaBusy = true;
      if (ui.snap) renderWarp(ui.snap);
      const j = await api("/api/warp/amnezia/upload", { name: f.name, conf: text });
      ui.amneziaBusy = false;
      if (j.ok) {
        inp.value = "";
        toast(`Конфиг «${f.name}» загружен` + ((ui.warpDraft && ui.warpDraft.provider === "amnezia") ? "" : " (выберите источник «Amnezia / WireGuard», чтобы использовать его)"), "ok");
      }
      refresh(true);
    });
    $("amnezia-list").addEventListener("click", async (ev) => {
      const sb = ev.target.closest("button[data-amz-select]");
      const cb = ev.target.closest("button[data-amz-check]");
      const rb = ev.target.closest("button[data-amz-remove]");
      if (sb) {
        ui.amneziaBusy = true;
        if (ui.snap) renderWarp(ui.snap);
        const j = await api("/api/warp/amnezia/select", { id: sb.dataset.amzSelect });
        ui.amneziaBusy = false;
        if (j.ok) toast("Конфиг выбран" + (j.error ? ". " + j.error : ""), "ok");
        refresh(true);
      } else if (cb) {
        ui.amneziaBusy = true;
        if (ui.snap) renderWarp(ui.snap);
        const j = await api("/api/warp/check", { kind: "amnezia", id: cb.dataset.amzCheck });
        ui.amneziaBusy = false;
        if (j.ok) toast(j.message || "Соединение работает", "ok");
        refresh(true);
      } else if (rb) {
        if (!confirm("Удалить этот .conf из списка?")) return;
        ui.amneziaBusy = true;
        if (ui.snap) renderWarp(ui.snap);
        const j = await api("/api/warp/amnezia/remove", { id: rb.dataset.amzRemove });
        ui.amneziaBusy = false;
        if (j.ok) toast(j.error || "Конфиг удалён", j.error ? "" : "ok");
        refresh(true);
      }
    });
    $("btn-warp-check").addEventListener("click", async () => {
      const draft = ui.warpDraft || {};
      const prov = draft.provider || "warp";
      const snap = ui.snap || {};
      let id = null;
      if (prov === "amnezia") {
        const am = (snap.warp && snap.warp.amnezia) || {};
        id = am.active || null;
        if (!id) { toast("Сначала загрузите .conf", "err"); return; }
      }
      ui.amneziaBusy = true;
      if (ui.snap) renderWarp(ui.snap);
      const j = await api("/api/warp/check", { kind: prov === "amnezia" ? "amnezia" : "warp", id });
      ui.amneziaBusy = false;
      if (j.ok) toast(j.message || "Соединение работает", "ok");
      refresh(true);
    });

    $("btn-kill-official").addEventListener("click", async () => {
      if (!confirm("Закрыть официальный Zapret GUI и его winws2? Активная стратегия ZapTune не пострадает — она будет перезапущена.")) return;
      const j = await api("/api/kill_official");
      if (j.ok) toast("Официальный Zapret закрыт", "ok");
      refresh(true);
    });
    $("btn-shutdown").addEventListener("click", async () => {
      if (!confirm("Завершить ZapTune? winws2 будет остановлен, обход блокировок перестанет работать до следующего запуска.")) return;
      const j = await api("/api/shutdown");
      if (j.ok) {
        toast("ZapTune остановлен. Окно можно закрыть.");
        try { window.close(); } catch (e) {}
      }
    });

    document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(true); });
    setPage(ui.page);
    refresh(true);
    ui.timer = setInterval(() => refresh(false), 2000);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
