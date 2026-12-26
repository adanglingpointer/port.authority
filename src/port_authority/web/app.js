"use strict";
// port.authority dashboard. No external dependencies; all data from /api/*.
(function () {
  let session = null;
  let listKind = "allow";
  const $ = (sel) => document.querySelector(sel);

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === "class") node.className = v;
      else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v);
    }
    for (const c of children) node.append(c instanceof Node ? c : document.createTextNode(c == null ? "" : String(c)));
    return node;
  }

  async function api(cmd, args) {
    const qs = args ? "?" + new URLSearchParams(args).toString() : "";
    const res = await fetch("/api/" + cmd + qs, { credentials: "same-origin" });
    if (res.status === 401) throw new Error("login");
    const data = await res.json();
    if (!data.ok) throw new Error(data.error || "request failed");
    return data.result;
  }

  async function act(cmd, body) {
    const res = await fetch("/api/" + cmd, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": session.csrf },
      body: JSON.stringify(body || {}),
    });
    const data = await res.json();
    toast(data.ok ? "Done: " + cmd : "Error: " + data.error);
    if (data.ok) refresh();
    return data;
  }

  let toastTimer = null;
  function toast(msg) {
    const t = $("#toast");
    t.textContent = msg; t.hidden = false;
    clearTimeout(toastTimer); toastTimer = setTimeout(() => (t.hidden = true), 4000);
  }

  const fmtTime = (ts) => ts ? new Date(ts * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "–";
  function fmtDur(s) {
    if (s == null) return "–";
    if (s >= 86400) return Math.floor(s / 86400) + "d " + Math.floor((s % 86400) / 3600) + "h";
    if (s >= 3600) return Math.floor(s / 3600) + "h " + Math.floor((s % 3600) / 60) + "m";
    return Math.max(1, Math.floor(s / 60)) + "m";
  }
  const scoreClass = (s) => (s >= 90 ? "s-hi" : s >= 50 ? "s-mid" : "s-lo");
  const isAdmin = () => session && session.role === "admin";

  function renderProtection(p) {
    const sel = $("#protection");
    if (!p || document.activeElement === sel) return;
    sel.value = p.setting;
    sel.disabled = !isAdmin();
    let note = p.label;
    if (p.setting === "monitor-then-on" && !p.on && p.switches_on_at) note += " · turns On in " + fmtDur(p.switches_on_at - Date.now() / 1000);
    if (p.setting === "monitor-then-on" && p.on) note += " · On";
    if (p.held_false_positives) note += " · waiting: false positives to review";
    if (p.mode_override) note += " · overridden by mode " + p.mode_override;
    sel.title = "Protection: " + note;
  }

  function renderStatus(s) {
    renderProtection(s.protection);
    const mode = $("#mode");
    mode.textContent = s.mode.toUpperCase();
    mode.className = "pill " + s.mode + (isAdmin() ? " clickable" : "");
    mode.title = isAdmin() ? "Click to switch mode" : "Mode (from " + s.mode_source + ")";
    const ev = s.events;
    $("#k-events").textContent = ev.events_24h;
    $("#k-blocked").textContent = ev.blocked_24h;
    $("#k-bans").textContent = s.lists.bans;
    $("#k-honeypot").textContent = (s.sensors.honeypot && s.sensors.honeypot.connections) || 0;
    $("#k-intel").textContent = (s.intel || []).reduce((a, f) => a + (f.entries || 0), 0);
    $("#k-llm").textContent = s.llm.enabled ? (s.llm.reviewed || 0) : "off";
    const w = $("#warnings");
    w.replaceChildren();
    if (s.warnings && s.warnings.length) {
      w.append(el("strong", {}, "Warnings"), el("ul", {}, ...s.warnings.map((x) => el("li", {}, x))));
      w.hidden = false;
    } else w.hidden = true;
    const kv = $("#sensors");
    kv.replaceChildren();
    const add = (k, v) => kv.append(el("dt", {}, k), el("dd", {}, v));
    add("Packet inspection", s.sensors.nfqueue.active ? "active · " + (s.sensors.nfqueue.packets || 0) + " packets" : "inactive");
    (s.sensors.weblog || []).forEach((wl) => add("Web log", wl.path + " · " + (wl.lines || 0) + " lines"));
    if (s.sensors.authlog) add("Auth log", s.sensors.authlog.source + " · " + s.sensors.authlog.failures + " failures, " + s.sensors.authlog.bruteforce + " brute-force bans");
    if (s.sensors.honeypot) add("Honeypot", "ports " + (s.sensors.honeypot.listening || []).join(", "));
    if (s.sensors.outbound) add("Outbound", s.sensors.outbound.mode + " · " + s.sensors.outbound.flagged + " flagged");
    add("Firewall", (s.firewall.applied ? "applied" : "NOT applied") + " · ports " + (Array.isArray(s.firewall.ports) ? s.firewall.ports.join(",") : s.firewall.ports));
    add("LLM", s.llm.enabled ? s.llm.provider + "/" + s.llm.model : "disabled");
    if (s.fastpath && s.fastpath.mode !== "off") add("Fast path", s.fastpath.mode);
    if (s.fleet && s.fleet.enabled) add("Fleet", (s.fleet.peers || []).length + " peers");
    $("#foot").textContent = "port.authority " + s.version + " · up " + fmtDur(s.uptime) + " · refreshed " + new Date().toLocaleTimeString();
  }

  function meter(label, pct, detail) {
    const cls = "meter" + (pct >= 100 ? " full" : pct >= 80 ? " hot" : "");
    return [el("div", {}, el("strong", {}, label + " "), el("span", { class: "muted" }, detail)),
            el("div", { class: cls }, el("span", { style: "width:" + Math.min(100, pct) + "%" }))];
  }

  function renderAdvanced(a, llmEnabled) {
    const box = $("#llm-budget");
    box.replaceChildren();
    const b = (a && a.llm_budget) || {};
    $("#llm-pause").hidden = !llmEnabled || !b.today;
    if (!llmEnabled || !b.today) {
      box.append(el("p", { class: "muted" }, "LLM review is disabled."));
    } else {
      const t = b.today, m = b.month;
      box.append(...meter("Today", t.percent, t.tokens.toLocaleString() + " / " + t.budget.toLocaleString() + " tokens · " + t.requests + " requests" + (m.cost_estimated ? " · ~$" + t.cost_usd.toFixed(2) : "")));
      box.append(...meter("This month", m.percent, m.tokens.toLocaleString() + " / " + m.budget.toLocaleString() + " tokens" + (m.cost_estimated ? " · ~$" + m.cost_usd.toFixed(2) + (m.cost_limit_usd ? " of $" + m.cost_limit_usd.toFixed(2) : "") : "")));
      if (t.refused) box.append(el("p", { class: "muted" }, t.refused + " calls refused by the budget today"));
      if (b.paused) box.append(el("p", { class: "sev-high" }, "LLM calls are paused."));
      if (b.circuit_open_for) box.append(el("p", { class: "sev-high" }, "Circuit breaker open (provider errors) for " + b.circuit_open_for + "s."));
      $("#llm-pause").textContent = b.paused ? "Resume LLM" : "Pause LLM";
      $("#llm-pause").dataset.paused = b.paused ? "1" : "";
    }
    const kv = $("#sensors");
    const add = (k, v) => kv.append(el("dt", {}, k), el("dd", {}, v));
    if (!a) return;
    if (a.runtime && a.runtime.active) add("Runtime monitor", (a.runtime.execs || 0) + " execs watched · " + (a.runtime.alerts || 0) + " alerts");
    if (a.ebpf && a.ebpf.enabled) add("eBPF agent", (a.ebpf.running ? "" : "not running · ") + (a.ebpf.learning ? "learning · " : "") + (a.ebpf.watched || 0) + " watched · " + (a.ebpf.findings || 0) + " findings" + (a.ebpf.blocking ? " · blocking (" + (a.ebpf.blocked || 0) + " blocked)" : ""));
    if (a.memory && a.memory.enabled) add("Memory scan", (a.memory.learning ? "learning · " : "") + (a.memory.processes || 0) + " processes · " + (a.memory.alerts || 0) + " findings" + (Object.keys(a.memory.restart_needed || {}).length ? " · " + Object.keys(a.memory.restart_needed).length + " need restart" : ""));
    if (a.suricata && a.suricata.loaded) add("ET rules", a.suricata.loaded + " imported · " + (a.suricata.matches || 0) + " matches");
    if (a.dns && a.dns.enabled) add("DNS", (a.dns.queries || 0) + " queries · " + (a.dns.flagged || 0) + " flagged");
    if (a.deception && a.deception.enabled) add("Deception", (a.deception.canaries || 0) + " canaries · " + (a.deception.planted || 0) + " decoy files");
    if (a.campaigns_active) add("Campaigns", a.campaigns_active + " active");
    if (a.virtual_patches && (a.virtual_patches.approved || a.virtual_patches.pending)) add("Virtual patches", a.virtual_patches.approved + " active · " + a.virtual_patches.pending + " pending");
    if (a.tarpit && a.tarpit.enabled) add("Tarpit", (a.tarpit.active || 0) + " held · " + (a.tarpit.trapped_seconds_total || 0) + "s wasted");
    if (a.cve && a.cve.enabled) add("CVE", (a.cve.exposed_kev_ports || []).length ? "known-exploited on ports " + a.cve.exposed_kev_ports.join(", ") : (a.cve.last_scan ? "no exposed KEV" : "not scanned yet"));
    if (a.playbooks && a.playbooks.pending) add("Playbooks", a.playbooks.pending + " awaiting approval");
    if (a.hub && a.hub.enabled) add("Hub", a.hub.error ? "error: " + a.hub.error : "connected");
  }

  function renderProtect(p) {
    const kv = $("#sensors");
    const add = (k, v) => kv.append(el("dt", {}, k), el("dd", {}, v));
    if (!p) return;
    if (p.proxy && p.proxy.enabled) add("Proxy hook", (p.proxy.allowed || 0) + " allowed · " + (p.proxy.challenged || 0) + " challenged · " + (p.proxy.blocked || 0) + " blocked");
    if (p.crs && p.crs.enabled) add("OWASP CRS", p.crs.rules + " rules");
    if (p.api && p.api.enabled) add("API schema", (p.api.specs || []).length + " specs · " + (p.api.violations || 0) + " violations · " + (p.api.discovered || 0) + " endpoints seen");
    if (p.fim && p.fim.enabled) add("File integrity", (p.fim.baseline_files || 0) + " files · " + (p.fim.alerts || 0) + " alerts" + (p.fim.realtime ? " · realtime" : ""));
    if (p.malware && p.malware.enabled) add("Malware scan", (p.malware.findings || 0) + " findings · " + (p.malware.quarantined || 0) + " quarantined");
    if (p.scenarios && p.scenarios.enabled) add("Scenarios", (p.scenarios.packs || []).join(", ") + " · " + (p.scenarios.reports || 0) + " detections");
    if (p.edge && p.edge.enabled) add("Edge push", Object.entries(p.edge.results || {}).map(([k, v]) => k + (v.ok ? " ok" : " error")).join(" · ") || "pending");
    if (p.k8s_policies && p.k8s_policies.policies) add("K8s policies", p.k8s_policies.policies.length + " policies · " + (p.k8s_policies.exec_violations || 0) + " exec · " + (p.k8s_policies.egress_violations || 0) + " egress violations");
    if (p.automode && p.automode.emergency) add("EMERGENCY", "enforce mode until " + new Date(p.automode.emergency.until * 1000).toLocaleTimeString() + " · " + (p.automode.emergency.reason || ""));
    if (p.shields && p.shields.enabled) add("CVE shields", (p.shields.active || []).length + " of 6 active · " + (p.shields.blocked || 0) + " blocked · " + (p.shields.counted || 0) + " counted");
    if (p.assessment) add("Hardening", p.assessment.score + "% · " + p.assessment.failed + " checks failing");
  }

  function renderIncidents(rows) {
    const tb = $("#incidents");
    tb.replaceChildren();
    rows.slice(0, 12).forEach((i) => tb.append(el("tr", {},
      el("td", { class: "sev-" + i.severity }, i.severity), el("td", {}, i.key),
      el("td", {}, i.stages.join(" › ")), el("td", { class: "muted" }, fmtTime(i.last_ts)))));
    if (!rows.length) tb.append(el("tr", {}, el("td", { colspan: 4, class: "muted" }, "None.")));
  }

  function renderChart(hourly) {
    const svg = $("#chart");
    svg.replaceChildren();
    const now = Math.floor(Date.now() / 3600000) * 3600;
    const buckets = [];
    for (let i = 23; i >= 0; i--) buckets.push({ hour: now - i * 3600, n: 0 });
    for (const h of hourly || []) { const b = buckets.find((x) => x.hour === h.hour); if (b) b.n = h.n; }
    const max = Math.max(1, ...buckets.map((b) => b.n));
    const w = 960 / buckets.length;
    const ns = "http://www.w3.org/2000/svg";
    buckets.forEach((b, i) => {
      const h = (b.n / max) * 110;
      const r = document.createElementNS(ns, "rect");
      r.setAttribute("x", i * w + 2); r.setAttribute("width", w - 4);
      r.setAttribute("y", 120 - h); r.setAttribute("height", Math.max(h, b.n ? 2 : 0)); r.setAttribute("rx", 2);
      const title = document.createElementNS(ns, "title");
      title.textContent = new Date(b.hour * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) + ": " + b.n + " events";
      r.append(title); svg.append(r);
      if (i % 4 === 0) {
        const t = document.createElementNS(ns, "text");
        t.setAttribute("x", i * w + 2); t.setAttribute("y", 136);
        t.textContent = new Date(b.hour * 1000).toLocaleTimeString([], { hour: "2-digit" });
        svg.append(t);
      }
    });
    $("#chart-note").textContent = "events per hour, last 24h · peak " + max;
  }

  function renderEvents(events) {
    const tb = $("#events tbody");
    tb.replaceChildren();
    for (const e of events) {
      const who = e.direction === "out" ? "→ " + e.dst_ip : e.src_ip + (e.country ? " · " + e.country.toUpperCase() : "");
      const why = [(e.reasons || [])[0] || ""];
      if (e.llm_verdict) why.push(" · LLM: " + e.llm_verdict + " (" + Math.round(e.llm_confidence * 100) + "%)");
      if (e.process) why.push(" · " + e.process);
      if (e.techniques && e.techniques.length) why.push(" · ATT&CK " + e.techniques.join(", "));
      const actions = el("td", { class: "admin-only" });
      if (e.label) actions.append(el("span", { class: "tag " + e.label }, e.label.toUpperCase()));
      else {
        actions.append(
          el("button", { type: "button", title: "False positive: label benign, suppress its rules", onclick: () => act("events.mark", { id: e.id, label: "fp", suppress: true }) }, "Not an attack"), " ",
          el("button", { type: "button", class: "danger", title: "Confirmed attack", onclick: () => act("events.mark", { id: e.id, label: "tp" }) }, "Confirm"));
      }
      tb.append(el("tr", {},
        el("td", {}, fmtTime(e.ts)), el("td", {}, who), el("td", {}, e.dst_port ? e.proto + "/" + e.dst_port : "—"),
        el("td", { class: "score " + scoreClass(e.score) }, e.score), el("td", {}, el("span", { class: "tag" }, e.action)),
        el("td", {}, e.sensor), el("td", { class: "why" }, why.join("")), actions));
    }
    if (!events.length) tb.append(el("tr", {}, el("td", { colspan: 8, class: "muted" }, "No events at this score.")));
  }

  function renderBans(bans) {
    const tb = $("#bans tbody");
    tb.replaceChildren();
    for (const b of bans) {
      tb.append(el("tr", {}, el("td", {}, b.ip + (b.level > 1 ? " ×" + b.level : "")), el("td", {}, fmtDur(b.remaining)),
        el("td", { class: "why" }, b.reason),
        el("td", { class: "admin-only" }, el("button", { type: "button", onclick: () => act("ban.remove", { ip: b.ip }) }, "Unban"))));
    }
    if (!bans.length) tb.append(el("tr", {}, el("td", { colspan: 4, class: "muted" }, "No active bans.")));
  }

  function renderList(entries) {
    const tb = $("#lists tbody");
    tb.replaceChildren();
    for (const e of entries) {
      const rm = e.source === "config" ? el("span", { class: "muted" }, "config") :
        el("button", { type: "button", onclick: () => act(listKind + ".remove", { network: e.network }) }, "Remove");
      tb.append(el("tr", {}, el("td", {}, e.network), el("td", {}, e.added_by), el("td", { class: "why" }, e.comment), el("td", { class: "admin-only" }, rm)));
    }
    if (!entries.length) tb.append(el("tr", {}, el("td", { colspan: 4, class: "muted" }, "Empty.")));
  }

  async function refresh() {
    try {
      const [status, events, bans, list, incidents] = await Promise.all([
        api("status"), api("events.list", { limit: 100, min_score: $("#minscore").value }), api("ban.list"), api(listKind + ".list"),
        api("incidents.list", { limit: 20, min_severity: "medium" }),
      ]);
      renderStatus(status); renderAdvanced(status.advanced, status.llm.enabled); renderProtect(status.protect); renderChart(status.events.hourly);
      renderEvents(events); renderBans(bans); renderList(list); renderIncidents(incidents);
    } catch (err) {
      if (err.message === "login") showLogin(); else toast(err.message);
    }
  }


  // ---------------------------------------------------------------- first-run setup (same answers as `port-authority setup`)
  let setupFound = null;
  async function openSetup() {
    $("#setup").hidden = false;
    try { setupFound = await api("setup.detect"); } catch (err) { toast(err.message); return; }
    const ul = $("#setup-found");
    ul.replaceChildren();
    for (const s of setupFound.stack) ul.append(el("li", {}, s.name + " (" + s.kind + ")" + (s.note ? ": " + s.note : "")));
    if (!setupFound.stack.length) ul.append(el("li", { class: "muted" }, "No web server, control panel, database or mail server found."));
    const tools = setupFound.security_tools || [];
    if (tools.length) ul.append(el("li", {}, "Other security tools: " + tools.map((t) => t.tool + (t.running ? "" : " (not running)")).join(", ") +
      ". They can run side by side; `sudo port-authority doctor` says how they fit together."));
    const logs = $("#setup-logs");
    logs.replaceChildren();
    for (const w of setupFound.web_logs) {
      logs.append(el("label", {}, el("input", { type: "checkbox", checked: "", "data-log": w.path }), " " + w.path + " ",
        el("span", { class: "muted" }, "(" + w.app + ", " + w.files + " now)")));
    }
    $("#setup-logs-box").hidden = !setupFound.web_logs.length;
    const local = setupFound.local_mail;
    $("#setup-via-local").disabled = !local;
    $("#setup-mta").textContent = local ? "(" + local.banner.slice(0, 60) + ")" : "(none found)";
    if (local) $("#setup-via-local").checked = true;
    $("#setup-ai").checked = !!(setupFound.ai && setupFound.ai.enabled);
    fillSetup(setupFound.previous || {});
    syncSetup();
  }

  // A second run starts from the earlier answers. Stored secrets are never sent to the page: an empty secret
  // field on a channel that is already set up keeps the stored one ("keep").
  let setupKeep = {};
  function fillSetup(prev) {
    const f = $("#setup-form");
    setupKeep = {};
    if (prev.protection) { const r = f.querySelector('input[name="protection"][value="' + prev.protection + '"]'); if (r) r.checked = true; }
    if (prev.email) {
      f.email.value = prev.email;
      if (prev.email_via) { const r = f.querySelector('input[name="email_via"][value="' + prev.email_via + '"]'); if (r && !r.disabled) r.checked = true; }
      if (prev.smtp) {
        f.smtp_host.value = prev.smtp.host || ""; f.smtp_port.value = prev.smtp.port || 587; f.smtp_user.value = prev.smtp.user || "";
        if (prev.smtp.keep) { setupKeep.smtp = true; f.smtp_password.placeholder = "stored; leave empty to keep it"; }
      }
      if (prev.mail_from) f.mail_from.value = prev.mail_from;
    }
    for (const ch of prev.channels || []) {
      const box = $('[data-channel="' + ch.type + '"]');
      if (!box) continue;
      box.checked = true;
      if (ch.keep) setupKeep[ch.type] = true;
      if (ch.type === "ntfy") { f.ntfy_topic.value = ch.topic || ""; f.ntfy_url.value = ch.url || "https://ntfy.sh"; }
      if (ch.type === "telegram") f.telegram_chat.value = ch.chat_id || "";
      const secret = { slack: "slack_url", discord: "discord_url", webhook: "webhook_url", telegram: "telegram_token", ntfy: "ntfy_token" }[ch.type];
      if (ch.keep && secret) f[secret].placeholder = "stored; leave empty to keep it";
    }
    if (typeof prev.cve === "boolean") f.cve.checked = prev.cve;
    if (prev.ai) {
      $("#setup-ai").checked = true;
      f.ai_provider.value = prev.ai.provider || "anthropic";
      f.ai_model.value = prev.ai.model || "";
      f.ai_base_url.value = prev.ai.base_url || "";
      f.ai_patches.checked = !!prev.ai.patches;
    }
  }

  function syncSetup() {
    const f = $("#setup-form");
    $("#setup-smtp").hidden = f.email_via.value !== "smtp";
    document.querySelectorAll("[data-channel]").forEach((c) => {
      $('[data-for="' + c.dataset.channel + '"]').hidden = !c.checked;
    });
    $("#setup-ai-box").hidden = !$("#setup-ai").checked;
    const prov = f.ai_provider.value;
    const ai = (setupFound && setupFound.ai) || { defaults: {}, keys: [] };
    f.ai_model.placeholder = ai.defaults[prov] ? ai.defaults[prov] + " (default)" : "a model name from your provider";
    $("#setup-ai-url").hidden = !(prov === "ollama" || prov === "openai_compatible");
    f.ai_base_url.placeholder = prov === "ollama" ? "empty = this machine" : "https://openrouter.ai/api/v1";
    $("#setup-ai-key").hidden = prov === "ollama";
    f.ai_key.placeholder = ai.keys.includes(prov) ? "stored; leave empty to keep it" : "";
    if (!f.ntfy_topic.value && setupFound) {
      const rnd = Array.from(crypto.getRandomValues(new Uint8Array(4)), (b) => b.toString(16).padStart(2, "0")).join("");
      f.ntfy_topic.value = "pa-" + setupFound.hostname.slice(0, 20).replace(/[^A-Za-z0-9_-]/g, "") + "-" + rnd;
    }
  }

  function setupAnswers() {
    const f = $("#setup-form");
    const a = { channels: [], web_logs: [], protection: f.protection.value };
    const keep = (k) => !!setupKeep[k];
    document.querySelectorAll("[data-log]").forEach((c) => { if (c.checked) a.web_logs.push(c.dataset.log); });
    if (f.email.value.trim()) {
      a.email = f.email.value.trim();
      a.email_via = f.email_via.value;
      if (a.email_via === "smtp") {
        a.smtp = { host: f.smtp_host.value, port: f.smtp_port.value, user: f.smtp_user.value, password: f.smtp_password.value,
                   starttls: f.smtp_port.value !== "25", keep: keep("smtp") };
        a.mail_from = f.mail_from.value;
      }
    }
    const on = (k) => $('[data-channel="' + k + '"]').checked;
    for (const k of ["slack", "discord", "webhook"]) if (on(k)) a.channels.push({ type: k, url: f[k + "_url"].value, keep: keep(k) });
    if (on("ntfy")) a.channels.push({ type: "ntfy", topic: f.ntfy_topic.value, url: f.ntfy_url.value, token: f.ntfy_token.value, keep: keep("ntfy") });
    if (on("telegram")) a.channels.push({ type: "telegram", token: f.telegram_token.value, chat_id: f.telegram_chat.value, keep: keep("telegram") });
    a.cve = f.cve.checked;
    if ($("#setup-ai").checked) {
      a.ai = { provider: f.ai_provider.value, model: f.ai_model.value.trim(), base_url: f.ai_base_url.value.trim(),
               key: f.ai_key.value.trim(), patches: f.ai_patches.checked };
    }
    return a;
  }

  async function saveSetup(ev) {
    ev.preventDefault();
    const out = $("#setup-result");
    out.hidden = false;
    out.className = "setup-result";
    out.replaceChildren(el("span", { class: "muted" }, "Saving…"));
    const res = await fetch("/api/setup.apply", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": session.csrf },
      body: JSON.stringify({ answers: setupAnswers() }),
    });
    const data = await res.json();
    if (!data.ok) {
      out.className = "setup-result bad";
      out.replaceChildren(el("strong", {}, "Not saved. "), data.error);
      return;
    }
    const r = data.result;
    const items = [];
    for (const [name, v] of Object.entries(r.test || {})) {
      const ok = v === "ok";
      items.push(el("li", { class: ok ? "ok" : "bad" }, "Test alert to " + name + ": " + (ok ? "sent" : "failed (" + String(v).replace(/^error: /, "") + ")")));
    }
    if (r.ai) items.push(el("li", {}, "AI helper: " + r.ai));
    for (const n of r.notes || []) items.push(el("li", {}, n.charAt(0).toUpperCase() + n.slice(1)));
    if (r.inventory) items.push(el("li", {}, "Snapshot of this machine saved: " + r.inventory +
      ". Anything new after this is reported once a day."));
    out.replaceChildren(el("strong", {}, "Saved."), el("ul", {}, ...items));
    $("#setup-form").querySelectorAll('input[type="password"]').forEach((i) => (i.value = ""));
    refresh();
  }

  function showLogin() { $("#app").hidden = true; $("#login").hidden = false; $(".bar-right").hidden = true; }

  async function init() {
    try { session = await api("session"); } catch (_) { showLogin(); return; }
    document.body.classList.toggle("is-admin", session.role === "admin");
    $("#who").textContent = session.user.replace(/^web:/, "") + " · " + session.role;
    $("#app").hidden = false;
    $("#mode").addEventListener("click", () => {
      if (!isAdmin()) return;
      const order = { MONITOR: "selective", SELECTIVE: "enforce", ENFORCE: "monitor" };
      const next = order[$("#mode").textContent] || "monitor";
      if (confirm("Switch to " + next.toUpperCase() + " mode?")) act("mode.set", { mode: next });
    });
    $("#minscore").addEventListener("change", refresh);
    $("#llm-pause").addEventListener("click", () => {
      const resume = $("#llm-pause").dataset.paused === "1";
      if (confirm(resume ? "Allow LLM calls again?" : "Stop all LLM calls now? Detection continues without LLM review.")) act(resume ? "llm.resume" : "llm.pause", {});
    });
    document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((x) => x.classList.remove("active"));
      t.classList.add("active"); listKind = t.dataset.list; refresh();
    }));
    $("#ban-form").addEventListener("submit", (ev) => { ev.preventDefault(); act("ban.add", { ip: ev.target.ip.value, ttl: 3600, reason: "manual (dashboard)" }); ev.target.reset(); });
    $("#list-form").addEventListener("submit", (ev) => { ev.preventDefault(); act(listKind + ".add", { network: ev.target.network.value, comment: ev.target.comment.value }); ev.target.reset(); });
    $("#protection").addEventListener("change", (ev) => {
      const v = ev.target.value;
      const warn = { on: "Block suspicious traffic and processes now?", off: "Turn protection Off? Firewall rules are removed and no alerts are sent.",
                     "monitor-then-on": "Watch for 24 hours, then block by itself?", monitor: "Stop blocking and only watch?" }[v];
      if (confirm(warn)) act("protection.set", { value: v }); else refresh();
    });
    $("#setup-open").addEventListener("click", openSetup);
    $("#setup-close").addEventListener("click", () => { $("#setup").hidden = true; localStorage.setItem("pa-setup-later", "1"); });
    $("#setup-form").addEventListener("change", syncSetup);
    $("#setup-form").addEventListener("submit", saveSetup);
    if (isAdmin() && !localStorage.getItem("pa-setup-later")) {
      api("setup.status").then((st) => { if (!st.done && !st.channels) openSetup(); }).catch(() => {});
    }
    refresh();
    setInterval(refresh, 10000);
  }
  init();
})();
