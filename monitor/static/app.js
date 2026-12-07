(() => {
  "use strict";

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

  const state = { data: null, view: "overview", busy: false, timer: null };
  const titles = {
    overview: ["Übersicht", "Live"],
    tabs: ["Tabs", "Browser"],
    sessions: ["Sessions", "Daemon"],
    agents: ["Agenten", "Registry"],
    scripts: ["Skripte", "Prozesse"],
    profiles: ["Cookie-Profile", "Speicher"],
    daemon: ["Daemon", "Session"],
    activity: ["Aktivität", "Protokoll"],
  };

  const esc = (value) =>
    String(value ?? "").replace(/[&<>"']/g, (ch) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[ch]));

  const icon = (name) => `<svg><use href="#i-${name}"/></svg>`;

  // ".../profiles/alpha/profile" -> "alpha", ".../opt/connect/session/profile" -> "session".
  // Never pick "some profile that is active": that shows the wrong account on
  // the daemon page because several profiles can be active at once.
  const profileFromPath = (path) => {
    const parts = String(path || "").split("/").filter(Boolean);
    if (!parts.length) return "—";
    return parts.length >= 2 ? parts[parts.length - 2] : parts[parts.length - 1];
  };


  const accountForProfile = (data, profile) =>
    (data.accounts || []).find((item) => item.profile === profile) || null;

  const accountLine = (account) => {
    if (!account) return "";
    const bits = [account.label || account.account, account.account, account.kind];
    if (account.state && account.state !== "ready") bits.push(account.state);
    if (account.lease) bits.push(`Lease ${account.lease.owner}`);
    return bits.filter(Boolean).join(" · ");
  };

  const fmtTime = (stamp) => {
    if (!stamp) return "—";
    const date = new Date(stamp);
    if (Number.isNaN(date.getTime())) return "—";
    return date.toLocaleTimeString("de-AT", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  };

  const fmtDate = (stamp) => {
    if (!stamp) return "—";
    const date = new Date(stamp);
    if (Number.isNaN(date.getTime())) return "—";
    return date.toLocaleDateString("de-AT", { day: "2-digit", month: "2-digit" }) + " " + fmtTime(stamp);
  };

  const fmtAge = (seconds) => {
    if (seconds == null) return "—";
    if (seconds < 60) return `${Math.round(seconds)} s`;
    if (seconds < 3600) return `${Math.round(seconds / 60)} min`;
    if (seconds < 86400) return `${(seconds / 3600).toFixed(1)} h`;
    return `${(seconds / 86400).toFixed(1)} d`;
  };

  const fmtUptime = (seconds) => {
    if (!seconds) return "—";
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    if (d) return `${d} d ${h} h`;
    if (h) return `${h} h ${m} min`;
    return `${m} min`;
  };

  const shortUrl = (url) => {
    if (!url) return "—";
    if (url.startsWith("about:")) return url;
    try {
      const parsed = new URL(url);
      const path = parsed.pathname === "/" ? "" : parsed.pathname;
      return (parsed.hostname + path).slice(0, 90);
    } catch {
      return url.slice(0, 90);
    }
  };

  const kindLabel = (kind) => ({
    agent: "Agent", tab: "Tab", script: "Skript", heartbeat: "Heartbeat",
  }[kind] || kind || "Info");

  // ---------------------------------------------------------------- toast
  function toast(message, type = "ok") {
    const wrap = $("#toasts");
    const node = document.createElement("div");
    node.className = `toast ${type}`;
    node.textContent = message;
    wrap.appendChild(node);
    setTimeout(() => {
      node.style.opacity = "0";
      node.style.transition = "opacity .2s ease";
      setTimeout(() => node.remove(), 220);
    }, 3800);
  }

  // --------------------------------------------------------------- modal
  let modalAction = null;
  function confirmDialog(title, text, label, action) {
    $("#modal-title").textContent = title;
    $("#modal-text").textContent = text;
    $("#modal-ok").textContent = label;
    modalAction = action;
    $("#modal").hidden = false;
    setTimeout(() => $("#modal-cancel").focus(), 30);
  }
  function closeModal() {
    $("#modal").hidden = true;
    modalAction = null;
  }

  // ---------------------------------------------------------------- fetch
  async function refresh() {
    if (state.busy) return;
    state.busy = true;
    try {
      const res = await fetch("/api/state", { cache: "no-store" });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      state.data = await res.json();
      render();
    } catch (err) {
      const alert = $("#daemon-alert");
      alert.hidden = false;
      $("#daemon-alert-text").textContent = ` Monitor-Server antwortet nicht: ${err.message}`;
      $("#side-daemon").textContent = "Monitor offline";
      $("#side-status .dot").className = "dot off";
    } finally {
      state.busy = false;
    }
  }

  async function post(url, body = {}) {
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok || !data.ok) {
        toast(data.error || `Aktion fehlgeschlagen (HTTP ${res.status})`, "err");
        return null;
      }
      toast("Erledigt.");
      await refresh();
      return data;
    } catch (err) {
      toast(`Netzwerkfehler: ${err.message}`, "err");
      return null;
    }
  }

  // --------------------------------------------------------------- render
  function render() {
    if (!state.data) return;
    const data = state.data;
    const daemon = data.daemon || {};
    const counts = data.counts || {};

    $("#updated").textContent = `Stand ${fmtTime(data.now)}`;
    $("#nav-tabs").textContent = counts.tabs ?? 0;
    $("#nav-sessions").textContent = counts.daemons ?? 0;
    $("#nav-agents").textContent = counts.agents_online ?? 0;
    $("#nav-scripts").textContent = counts.scripts_running ?? 0;
    $("#nav-profiles").textContent = counts.profiles ?? 0;

    const alert = $("#daemon-alert");
    const alerts = data.alerts || [];
    const busyMs = Number(daemon.cmd_age_ms || 0);
    if (daemon.error) {
      alert.hidden = false;
      $("#daemon-alert-text").textContent = ` ${daemon.error}`;
    } else if (daemon.current_cmd && busyMs > 5000) {
      alert.hidden = false;
      $("#daemon-alert-text").textContent =
        ` Daemon haengt in "${daemon.current_cmd}" seit ${Math.round(busyMs / 1000)} s`;
    } else if (alerts.length) {
      alert.hidden = false;
      $("#daemon-alert-text").textContent = " " + alerts.map((item) => item.text).join(" · ");
    } else {
      alert.hidden = true;
    }

    const challenges = data.challenges || [];
    const challengeAlert = $("#challenge-alert");
    if (challenges.length) {
      challengeAlert.hidden = false;
      $("#challenge-text").textContent = " " + challenges.map((item) =>
        `${item.name}: ${(item.markers || []).join(", ")} auf ${item.url || "unbekannter Seite"}`
      ).join(" · ") + " — im sichtbaren Browser lösen, dann aktualisieren.";
    } else {
      challengeAlert.hidden = true;
    }

    const online = Boolean(daemon.ok && daemon.ready);
    $("#side-status .dot").className = `dot ${online ? "on" : "off"}`;
    $("#side-daemon").textContent = online ? "verbunden" : "nicht erreichbar";
    $("#side-socket").textContent = daemon.socket || "session.sock";

    renderSessionOptions(data);
    renderSessions(data);
    renderStats(data);
    renderOverview(data);
    renderTabs(data);
    renderAgents(data);
    renderScripts(data);
    renderProfiles(data);
    renderDaemon(data);
    renderActivity(data);
  }

  function statCard(iconName, value, label, hint, pill = "") {
    return `
      <div class="stat">
        <div class="stat-top">
          <div class="icon">${icon(iconName)}</div>
          ${pill ? `<span class="pill ${pill.cls}">${esc(pill.text)}</span>` : ""}
        </div>
        <div class="value">${esc(value)}</div>
        <div class="label">${esc(label)}</div>
        <div class="stat-hint" title="${esc(hint)}">${esc(hint)}</div>
      </div>`;
  }

  function renderSessionOptions(data) {
    const options = [];
    for (const daemon of data.daemons || []) {
      if (daemon.kind === "main") {
        options.push({ value: "main", label: "Haupt-Daemon" });
      } else {
        options.push({ value: daemon.id, label: `${daemon.name} (${daemon.headless ? "headless" : "sichtbar"})` });
      }
      for (const ctx of daemon.contexts || []) {
        if (ctx.id !== "default") {
          options.push({
            value: `ctx:${ctx.id}`,
            label: `${daemon.kind === "main" ? "Haupt" : daemon.name} / Kontext ${ctx.name || ctx.id}`,
          });
        }
      }
    }
    const tabFilter = $("#tab-filter");
    if (tabFilter) {
      const current = tabFilter.value;
      tabFilter.innerHTML = `<option value="">Alle Sessions</option>` + options.map((item) =>
        `<option value="${esc(item.value)}">${esc(item.label)}</option>`
      ).join("");
      tabFilter.value = current;
    }
    {
      const select = $("#script-session");
      if (select) {
        const current = select.value;
        select.innerHTML = `<option value="">Alle Sessions</option>` + options.map((item) =>
          `<option value="${esc(item.value)}">${esc(item.label)}</option>`
        ).join("");
        select.value = options.some((item) => item.value === current) ? current : "";
      }
    }
    for (const id of ["open-daemon"]) {
      const select = $(`#${id}`);
      if (!select) continue;
      const current = select.value;
      select.innerHTML = options.map((item) =>
        `<option value="${esc(item.value)}">${esc(item.label)}</option>`
      ).join("");
      if (options.some((item) => item.value === current)) select.value = current;
    }
  }

  function renderSessions(data) {
    const daemons = data.daemons || [];
    $("#sessions-pill").textContent = `${daemons.filter((item) => item.ok).length} online · ${daemons.length} gesamt`;
    $("#sessions-grid").innerHTML = daemons.map((daemon) => {
      const tabs = (data.tabs || []).filter((tab) => tab.daemon === daemon.id);
      const contexts = daemon.contexts || [];
      return `
        <div class="session-card ${daemon.kind === "main" ? "main" : ""}">
          <h3>${esc(daemon.name)}</h3>
          <div class="sub">${esc(daemon.kind)} · ${esc(daemon.socket)}</div>
          ${daemon.account ? `<div class="sub">Konto ${esc(accountLine(daemon.account))}</div>` : `<div class="sub">kein Konto im Guard registriert</div>`}
          ${(daemon.contexts || []).map((ctx) => {
            const who = ctx.account ? esc(ctx.account.label || ctx.account.account) : "—";
            return `<div class="sub">Kontext <b>${esc(ctx.id)}</b> · ${who}</div>`;
          }).join("")}
          <div class="session-meta">
            <span>Status <b>${daemon.ok ? "online" : "offline"}</b></span>
            <span>Modus <b>${daemon.headless == null ? "—" : daemon.headless ? "headless" : "sichtbar"}</b></span>
            <span>Tabs <b>${tabs.length}</b></span>
            <span>Kontexte <b>${contexts.length}</b></span>
          </div>
          ${daemon.challenge && (daemon.challenge.markers || []).length ? `<p class="note">Challenge: ${esc((daemon.challenge.markers || []).join(", "))}</p>` : ""}
          <div class="session-actions">
            ${daemon.kind === "profile" && daemon.ok
              ? `<button class="btn ghost small" data-session-mode="${esc(daemon.id)}" data-headed="${daemon.headless ? "1" : "0"}">${daemon.headless ? "Sichtbar starten" : "Headless starten"}</button>`
              : ""}
            <button class="btn ghost small" data-session-tabs="${esc(daemon.id)}">Tabs anzeigen</button>
          </div>
        </div>`;
    }).join("") || `<div class="empty">Keine Sessions.</div>`;
  }

  function renderStats(data) {
    const d = data.daemon || {};
    const c = data.counts || {};
    const active = (data.tabs || []).find((tab) => tab.active);
    $("#stat-cards").innerHTML = [
      statCard("tabs", c.tabs ?? 0, "Offene Tabs", active ? shortUrl(active.url) : "kein aktiver Tab", {
        text: d.ready ? "live" : "leer", cls: d.ready ? "ok" : "warn",
      }),
      statCard("agents", c.agents_online ?? 0, "Agenten online", `${c.agents_total ?? 0} insgesamt`, {
        text: c.agents_online ? "aktiv" : "keine", cls: c.agents_online ? "ok" : "",
      }),
      statCard("scripts", c.scripts_running ?? 0, "Skripte laufen", `${c.scripts_total ?? 0} registriert`),
      statCard("profiles", c.profiles ?? 0, "Cookie-Profile", "getrennte Firefox-Profile"),
      statCard("profiles", c.accounts ?? 0, "Konten im Guard", "Konto → Profil/Lease"),
      statCard("daemon", d.ok ? "online" : "offline", "Daemon", d.version ? `v${d.version}` : "Session-Socket", {
        text: d.headless ? "headless" : "sichtbar", cls: d.ok ? "ok" : "bad",
      }),
    ].join("");
  }

  function renderOverview(data) {
    const d = data.daemon || {};
    const rows = [
      ["Status", d.ok ? "verbunden" : "nicht erreichbar"],
      ["PID", d.pid || "—"],
      ["Browser-PID", d.browser_pid || "—"],
      ["Version", d.version || "—"],
      ["Uptime", fmtUptime(d.uptime_s)],
      ["Speicher", d.rss_human || "—"],
      ["Heartbeat", d.heartbeat_age_ms != null ? `${d.heartbeat_age_ms} ms` : "—"],
      ["Profil", [profileFromPath(d.profile), accountForProfile(data, profileFromPath(d.profile))?.label].filter(Boolean).join(" · ")],
      ["Letzte Probe", d.probe_age_s != null ? `${d.probe_age_s} s` : "—"],
    ];
    $("#overview-daemon").innerHTML = rows.map(([k, v]) => `
      <div class="item"><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div></div>
    `).join("");
    const pill = $("#daemon-pill");
    pill.textContent = d.ok ? "verbunden" : "offline";
    pill.className = `pill ${d.ok ? "ok" : "bad"}`;

    $("#overview-events").innerHTML = (data.events || []).slice(0, 7).map((event) => `
      <div class="event">
        <div class="when">${esc(fmtTime(event.at))}</div>
        <div class="what"><span class="kind ${esc(event.kind)}">${esc(kindLabel(event.kind))}</span>${esc(event.text)}</div>
      </div>
    `).join("") || `<div class="empty">Noch keine Ereignisse.</div>`;

    $("#overview-tabs").innerHTML = (data.tabs || []).slice(0, 5).map((tab) => `
      <div class="event">
        <div class="when">#${esc(tab.id)}</div>
        <div class="what"><span class="kind tab">${tab.active ? "aktiv" : "tab"}</span>${esc(tab.title)} <span class="tab-sub">${esc(shortUrl(tab.url))}</span></div>
      </div>
    `).join("") || `<div class="empty">Keine Tabs offen.</div>`;

    const agents = data.agents || [];
    $("#overview-agents").innerHTML = agents.slice(0, 4).map((agent) => `
      <div class="event">
        <div class="when"><span class="dot ${agent.online ? "on" : "off"}"></span></div>
        <div class="what"><strong>${esc(agent.name)}</strong>
          <span class="tab-sub">${esc(agent.task || "keine Aufgabe")}</span>
        </div>
      </div>
    `).join("") || `<div class="empty">Noch kein Agent eingetragen.</div>`;
  }

  function renderTabs(data) {
    const filter = $("#tab-filter")?.value || "";
    const allTabs = data.tabs || [];
    const tabs = filter
      ? allTabs.filter((tab) => (tab.daemon || "main") === filter)
      : allTabs;
    $("#tabs-count").textContent = `${tabs.length} Tab${tabs.length === 1 ? "" : "s"}${filter ? " · " + filter : ""}`;
    $("#tabs-body").innerHTML = tabs.map((tab) => `
      <tr>
        <td><span class="dot ${tab.active ? "on" : ""}"></span></td>
        <td class="id">${esc(tab.daemon_name || tab.daemon || "main")}${tab.context && tab.context !== "default" ? `<div class="tab-sub">ctx ${esc(tab.context)}</div>` : ""}${tab.account ? `<div class="tab-sub">${esc(tab.account.label || tab.account.account)}</div>` : ""}</td>
        <td>
          <div class="tab-title">${esc(tab.title)}</div>
          <div class="tab-sub">${tab.active ? `aktiver Tab${tab.context && tab.context !== "default" ? ` in ${tab.context}` : ""}` : "im Hintergrund"}${tab.health === "blank" ? " · leer" : tab.health === "loading" ? " · lädt" : tab.health === "login_wall" ? " · Login-Wand" : tab.health === "challenge" ? " · Challenge" : tab.health === "blocked" ? " · blockiert" : tab.health === "rate_limited" ? " · Rate-Limit" : tab.health === "error" ? " · Fehler" : ""}${tab.phase ? ` · ${esc(tab.phase)}` : ""}</div>
        </td>
        <td class="url" title="${esc(tab.url)}">${esc(shortUrl(tab.url))}</td>
        <td class="id">#${esc(tab.id)}</td>
        <td>
          <div class="row-actions">
            <button class="icon-btn danger" data-close-tab="${esc(tab.id)}" data-daemon="${esc(tab.daemon || "main")}" data-context="${esc(tab.context || "")}" title="Tab schließen">${icon("x")}</button>
          </div>
        </td>
      </tr>
    `).join("");
    $("#tabs-empty").hidden = tabs.length > 0;
    $("#tabs-body").closest(".table-wrap").hidden = tabs.length === 0;
  }

  function renderAgents(data) {
    const agents = data.agents || [];
    const online = agents.filter((agent) => agent.online).length;
    $("#agents-pill").textContent = `${online} online · ${agents.length} gesamt`;
    $("#agents-pill").className = `pill ${online ? "ok" : ""}`;
    const scripts = data.scripts || [];
    $("#agents-grid").innerHTML = agents.slice().sort((a, b) => a.name.localeCompare(b.name, "de")).map((agent) => {
      const own = scripts.filter((script) => script.agent_id === agent.id);
      const running = own.filter((script) => script.alive).length;
      return `
        <div class="agent ${agent.online ? "" : "offline"}">
          <div class="agent-head">
            <div class="agent-avatar">${esc((agent.name || "?").slice(0, 1).toUpperCase())}</div>
            <div style="min-width:0;flex:1">
              <div class="agent-name">${esc(agent.name)}</div>
              <div class="agent-kind">${esc(agent.kind)}</div>
            </div>
            <span class="pill ${agent.online ? "ok" : agent.stale ? "warn" : ""}">${agent.online ? (agent.orphan ? "verwaist" : "online") : agent.stale ? "verwaist" : "offline"}</span>
          </div>
          <div class="agent-task ${agent.task ? "" : "empty"}">${esc(agent.task || "keine Aufgabe")}</div>
          <div class="agent-meta">
            <span>PID <b>${esc(agent.pid || "—")}</b></span>
            <span>Heartbeat <b>${fmtAge(agent.age_s)}</b></span>
            <span>Skripte <b>${running}/${own.length}</b></span>
            ${agent.meta && agent.meta.model ? `<span>Modell <b>${esc(agent.meta.model)}</b></span>` : ""}
            ${agent.meta && agent.meta.profile ? `<span>Profil <b>${esc(agent.meta.profile)}</b></span>` : ""}
            ${agent.meta && agent.meta.slot ? `<span>Slot <b>${esc(agent.meta.slot)}</b></span>` : ""}
            ${agent.meta && agent.meta.session ? `<span>Kontext <b>${esc(agent.meta.session)}</b></span>` : ""}
            ${agent.meta && agent.meta.role ? `<span>Rolle <b>${esc(agent.meta.role)}</b></span>` : ""}
          </div>
          <div class="agent-actions">
            ${agent.online ? "" : `<button class="btn ghost small" data-remove-agent="${esc(agent.id)}">Entfernen</button>`}
          </div>
        </div>`;
    }).join("");
    $("#agents-empty").hidden = agents.length > 0;
    $("#agents-grid").hidden = agents.length === 0;
  }

  function renderScripts(data) {
    const filter = $("#script-session")?.value || "";
    const all = data.scripts || [];
    const scripts = filter
      ? all.filter((script) => script.binding === "general" || (script.session || "main") === filter)
      : all;
    const running = scripts.filter((script) => script.alive).length;
    $("#scripts-pill").textContent = `${running} laufen · ${scripts.length}${filter ? " in " + filter : ""}`;
    $("#scripts-pill").className = `pill ${running ? "ok" : ""}`;
    $("#scripts-body").innerHTML = scripts.map((script) => {
      const actual = script.detected_session || script.session || "main";
      const note = script.detected_session && script.session && script.session !== script.detected_session
        ? `gesetzt: ${script.session}`
        : script.detected_profile
          ? `Profil ${script.detected_profile}`
          : script.detected_context
            ? `Kontext ${script.detected_context}`
            : "aus Umgebung erkannt";
      return `
      <tr>
        <td><span class="dot ${script.alive ? "on" : "off"}"></span></td>
        <td>
          <div class="tab-title">${esc(script.name)}</div>
          <div class="tab-sub">${esc(script.path || "kein Pfad")}</div>
          ${script.description ? `<div class="tab-sub tab-desc" title="${esc(script.description)}">${esc(script.description)}</div>` : ""}
        </td>
        <td>
          ${script.binding === "general"
            ? `<span class="pill ok">general</span><div class="tab-sub">überall nutzbar</div>`
            : `<span class="pill warn">gebunden</span><div class="tab-sub">${esc(script.account ? `Konto ${script.account}` : actual)}</div>`}
          ${script.uses_browser && !script.session_aware ? `<div class="tab-sub" style="color:var(--danger)">hardcoded, ignoriert Session</div>` : ""}
          ${script.uses_browser ? "" : `<div class="tab-sub">kein Browser</div>`}
        </td>
        <td>${esc(script.agent_name)}</td>
        <td class="id">${esc(script.pid || "—")}</td>
        <td class="id">${esc(fmtDate(script.created_at))}</td>
        <td>
          <div class="row-actions">
            ${script.alive
              ? `<button class="icon-btn danger" data-stop-script="${esc(script.id)}" title="Ausschalten">${icon("stop")}</button>`
              : script.startable
                ? `<button class="icon-btn go" data-start-script="${esc(script.id)}" title="Einschalten">${icon("play")}</button>
                   <button class="icon-btn" data-bind-script="${esc(script.id)}" title="${script.binding === "general" ? "An Session binden" : "Bindung lösen"}">${icon("bolt")}</button>`
                : `<span class="pill">beendet</span>`}
          </div>
        </td>
      </tr>`;
    }).join("");
    $("#scripts-empty").hidden = scripts.length > 0;
    $("#scripts-empty").textContent = filter
      ? `Keine Skripte für ${filter}.`
      : "Keine Skripte registriert.";
    $("#scripts-body").closest(".table-wrap").hidden = scripts.length === 0;
  }

  function renderProfiles(data) {
    const profiles = data.profiles || [];
    $("#profiles-pill").textContent = `${profiles.length} Profile`;
    $("#profiles-grid").innerHTML = profiles.map((profile) => `
      <div class="profile ${profile.active ? "active" : ""}" data-profile="${esc(profile.name)}" role="button" tabindex="0">
        <div class="profile-top">
          <div class="profile-name">${icon("cookie")} ${esc(profile.name)}</div>
          ${profile.active ? `<span class="pill ok">aktiv</span>` : ""}
          ${profile.active && profile.headless != null ? `<span class="pill">${profile.headless ? "headless" : "sichtbar"}</span>` : ""}
        </div>
        <div class="profile-path" title="${esc(profile.path)}">${esc(profile.path)}</div>
        <div class="profile-stats">
          <div><div class="n">${profile.cookies == null ? "—" : Number(profile.cookies).toLocaleString("de-AT")}</div><div class="l">Cookies</div></div>
          <div><div class="n">${esc(profile.size_human || "—")}</div><div class="l">Größe</div></div>
          <div><div class="n">${esc(profile.modified ? fmtDate(profile.modified) : "—")}</div><div class="l">geändert</div></div>
        </div>
      </div>
    `).join("");
    $("#profiles-empty").hidden = profiles.length > 0;
    $("#profiles-grid").hidden = profiles.length === 0;
  }

  function sparkline(points) {
    const values = (points || []).map((p) => Number(p[1])).filter((v) => Number.isFinite(v));
    if (values.length < 2) return "";
    const max = Math.max(...values, 1);
    const w = 120, h = 22;
    const step = w / (values.length - 1);
    const path = values.map((v, i) => `${i ? "L" : "M"}${(i * step).toFixed(1)},${(h - (v / max) * (h - 2) - 1).toFixed(1)}`).join(" ");
    return `<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"><path d="${path}" fill="none" stroke="currentColor" stroke-width="1.3"/></svg>`;
  }

  function renderDaemon(data) {
    const d = data.daemon || {};
    const rows = [
      ["Status", d.ok ? "verbunden" : "nicht erreichbar"],
      ["Ready", d.ready ? "ja" : "nein"],
      ["Session-PID", d.session_pid || "—"],
      ["Browser-PID", d.browser_pid || "—"],
      ["Version", d.version || "—"],
      ["Uptime", fmtUptime(d.uptime_s)],
      ["Speicher", d.rss_human || "—"],
      ["Profil", [profileFromPath(d.profile), accountForProfile(data, profileFromPath(d.profile))?.label].filter(Boolean).join(" · ")],
      ["Aktiver Tab", d.active ?? "—"],
      ["Heartbeat", d.heartbeat_age_ms != null ? `${d.heartbeat_age_ms} ms` : "—"],
      ["Letzte Probe", d.probe_age_s != null ? `${d.probe_age_s} s` : "—"],
      ["Bidi", d.bidi || "—"],
      ["Headless", d.headless == null ? "—" : d.headless ? "ja" : "nein"],
      ["Laufender Befehl", d.current_cmd || "—"],
      ["Socket", d.socket || "—"],
    ];
    $("#daemon-kv").innerHTML = rows.map(([k, v]) => `
      <div class="item"><div class="k">${esc(k)}</div><div class="v ${k === "Socket" || k === "Profil" ? "mono" : ""}" title="${esc(v)}">${esc(v)}</div></div>
    `).join("") + (() => {
      const main = (data.daemons || []).find((item) => item.id === "main") || {};
      const points = main.hb_history || [];
      if (points.length < 2) return "";
      const stats = main.hb_stats || {};
      return `<div class="item"><div class="k">Heartbeat-Verlauf</div><div class="v" style="color:var(--accent)">${sparkline(points)} <span class="tab-sub">min ${stats.min} · avg ${stats.avg} · max ${stats.max}</span></div></div>`;
    })();
    const pill = $("#daemon-state-pill");
    pill.textContent = d.ok ? "verbunden" : "offline";
    pill.className = `pill ${d.ok ? "ok" : "bad"}`;
    $("#daemon-features").innerHTML = (d.features || []).map((feature) => `<span class="chip">${esc(feature)}</span>`).join("") || `<span class="empty">Keine Features gemeldet.</span>`;
    $("#daemon-cmdline").textContent = d.cmdline || "Kein Prozess gefunden.";
  }

  function renderActivity(data) {
    const events = data.events || [];
    $("#activity-pill").textContent = `${events.length} Einträge`;
    $("#activity-list").innerHTML = events.map((event) => `
      <div class="event">
        <div class="when">${esc(fmtDate(event.at))}</div>
        <div class="what"><span class="kind ${esc(event.kind)}">${esc(kindLabel(event.kind))}</span>${esc(event.text)}${event.cid ? ` <span class="tab-sub">#${esc(event.cid)}</span>` : ""}</div>
      </div>
    `).join("") || `<div class="empty">Noch keine Aktivität.</div>`;
  }

  async function openProfile(name) {
    const modal = $("#profile-modal");
    const body = $("#profile-body");
    $("#profile-title").textContent = name;
    $("#profile-path").textContent = "";
    body.innerHTML = `<div class="empty">Lade Cookies und Logins …</div>`;
    modal.hidden = false;
    try {
      const res = await fetch(`/api/profiles/${encodeURIComponent(name)}`, { cache: "no-store" });
      const data = await res.json();
      if (!res.ok || !data.ok) throw new Error(data.error || `HTTP ${res.status}`);
      $("#profile-path").textContent = data.path || "";
      const cookieRows = (data.cookies || []).map((item) => `
        <tr><td class="host">${esc(item.host)}</td>
        <td class="num">${item.count}</td><td class="num">${item.secure}</td><td class="num">${item.session}</td></tr>`).join("");
      body.innerHTML = `
        <h4 class="profile-section">Cookies · ${data.cookie_total}</h4>
        ${cookieRows ? `<table class="profile-table"><thead><tr><th>Domain</th><th>Anzahl</th><th>Secure</th><th>Session</th></tr></thead><tbody>${cookieRows}</tbody></table>` : `<div class="empty">Keine Cookies.</div>`}
      `;
    } catch (err) {
      body.innerHTML = `<div class="empty">Fehler: ${esc(err.message)}</div>`;
    }
  }

  function closeProfile() {
    $("#profile-modal").hidden = true;
  }

  // --------------------------------------------------------------- actions
  async function closeTab(id, daemon = "main", context = "") {
    const where = `${daemon}${context && context !== "default" ? ` / ${context}` : ""}`;
    confirmDialog("Tab schließen?", `Tab #${id} in ${where} wird geschlossen.`, "Schließen", async () => {
      closeModal();
      await post("/api/tabs/close", { id: Number(id), daemon, context });
    });
  }

  async function stopScript(id) {
    confirmDialog("Skript stoppen?", "Der Prozess bekommt SIGTERM. Der Agent bleibt eingetragen.", "Stoppen", async () => {
      closeModal();
      await post("/api/scripts/stop", { id });
    });
  }

  async function startScript(id) {
    const script = (state.data?.scripts || []).find((item) => item.id === id);
    const name = script ? script.name : id;
    const target = $("#script-session")?.value || script?.session || "main";
    confirmDialog("Skript starten?", `${name} wird in ${target} eingeschaltet.`, "Starten", async () => {
      closeModal();
      const result = await post("/api/scripts/start", { id, session: target });
      if (result) toast(result.already ? `${name} läuft schon.` : `${name} gestartet.`);
    });
  }

  async function setSessionMode(id, headed) {
    confirmDialog(
      headed ? "Sichtbar starten?" : "Headless starten?",
      `${id} wird neu gestartet; offene HTTP-Tabs werden danach wieder geöffnet.`,
      headed ? "Sichtbar" : "Headless",
      async () => {
        closeModal();
        const result = await post("/api/sessions/mode", { daemon: id, headed });
        if (result) toast(`${id}: ${result.mode}, ${result.restored || 0} Tabs wieder geöffnet.`);
      },
    );
  }

  function showSessionTabs(id) {
    $("#tab-filter").value = id;
    showView("tabs");
    renderTabs(state.data || {});
  }

  async function bindScript(id) {
    const script = (state.data?.scripts || []).find((item) => item.id === id);
    if (!script) return;
    if (script.binding !== "general") {
      const result = await post("/api/scripts/unbind", { id });
      if (result) toast(`${script.name} ist jetzt general.`);
      return;
    }
    const sessions = (state.data?.daemons || []).flatMap((daemon) => {
      const values = daemon.kind === "main" ? ["main"] : [daemon.id];
      return values.concat((daemon.contexts || []).filter((ctx) => ctx.id !== "default").map((ctx) => `ctx:${ctx.id}`));
    });
    const accounts = (state.data?.accounts || []).map((item) => item.account);
    const answer = window.prompt(
      `Ziel für ${script.name}:\n\nKonto: ${accounts.join(", ") || "—"}\nSession: ${sessions.join(", ") || "main"}`,
      script.account || script.session || "main",
    );
    if (answer === null || !answer.trim()) return;
    const chosen = answer.trim();
    if (accounts.includes(chosen)) {
      const result = await post("/api/scripts/bind", { id, account: chosen });
      if (result) toast(`${script.name} an Konto ${chosen} gebunden.`);
      return;
    }
    if (!sessions.includes(chosen) && chosen !== "main") {
      toast(`Unbekanntes Ziel: ${chosen}`, "err");
      return;
    }
    const result = await post("/api/scripts/bind", { id, session: chosen });
    if (result) toast(`${script.name} an ${result.session} gebunden.`);
  }

  async function removeAgent(id) {
    confirmDialog("Agent entfernen?", "Der Eintrag und seine Skripte werden aus der Registry gelöscht.", "Entfernen", async () => {
      closeModal();
      await post("/api/agents/remove", { id });
    });
  }

  async function openTab() {
    const input = $("#new-tab-url");
    const url = input.value.trim();
    if (!url) {
      input.focus();
      return;
    }
    const button = $("#open-tab-btn");
    button.disabled = true;
    const daemon = $("#open-daemon")?.value || "main";
    const result = await post("/api/tabs/open", { url, daemon });
    button.disabled = false;
    if (result) input.value = "";
  }

  async function pruneTabs() {
    confirmDialog("Alte Tabs schließen?", "Alle Tabs außer dem aktiven bleiben geschlossen.", "Aufräumen", async () => {
      closeModal();
      const result = await post("/api/tabs/prune");
      if (result) toast(`${result.closed} Tab(s) geschlossen.`);
    });
  }

  // ---------------------------------------------------------------- views
  function showView(name) {
    if (!titles[name]) return;
    state.view = name;
    if (location.hash !== `#${name}`) history.replaceState(null, "", `#${name}`);
    $$(".view").forEach((view) => view.classList.toggle("active", view.id === `view-${name}`));
    $$(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.view === name));
    const [title, eyebrow] = titles[name];
    $("#view-title").textContent = title;
    $("#view-eyebrow").textContent = eyebrow;
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  // ---------------------------------------------------------------- wire
  function wire() {
    $$(".nav-item").forEach((item) => item.addEventListener("click", () => showView(item.dataset.view)));
    document.addEventListener("click", (event) => {
      const goto = event.target.closest("[data-goto]");
      if (goto) showView(goto.dataset.goto);
      const close = event.target.closest("[data-close-tab]");
      if (close) closeTab(close.dataset.closeTab, close.dataset.daemon || "main", close.dataset.context || "");
      const stop = event.target.closest("[data-stop-script]");
      if (stop) stopScript(stop.dataset.stopScript);
      const start = event.target.closest("[data-start-script]");
      if (start) startScript(start.dataset.startScript);
      const bind = event.target.closest("[data-bind-script]");
      if (bind) bindScript(bind.dataset.bindScript);
      const remove = event.target.closest("[data-remove-agent]");
      if (remove) removeAgent(remove.dataset.removeAgent);
      const mode = event.target.closest("[data-session-mode]");
      if (mode) setSessionMode(mode.dataset.sessionMode, mode.dataset.headed === "1");
      const sessionTabs = event.target.closest("[data-session-tabs]");
      if (sessionTabs) showSessionTabs(sessionTabs.dataset.sessionTabs);
      const profileCard = event.target.closest("[data-profile]");
      if (profileCard) openProfile(profileCard.dataset.profile);
    });
    $("#refresh-btn").addEventListener("click", refresh);
    $("#tab-filter").addEventListener("change", () => renderTabs(state.data || {}));
    $("#script-session").addEventListener("change", () => renderScripts(state.data || {}));
    $("#agents-prune").addEventListener("click", async () => {
      const res = await fetch("/api/agents/prune", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
      const data = await res.json().catch(() => ({}));
      toast(data.removed != null ? `${data.removed} verwaiste Agenten entfernt` : (data.error || "Fehler"), !res.ok);
      refresh();
    });
    $("#daemon-restart").addEventListener("click", async () => {
      const res = await fetch("/api/daemons/restart", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ daemon: "main" }) });
      const data = await res.json().catch(() => ({}));
      toast(data.ok ? "Daemon startet neu" : (data.error || "Fehler"), !res.ok);
      setTimeout(refresh, 6000);
    });
    $("#open-tab-btn").addEventListener("click", openTab);
    $("#prune-btn").addEventListener("click", pruneTabs);
    $("#new-tab-url").addEventListener("keydown", (event) => {
      if (event.key === "Enter") openTab();
    });
    $("#modal-cancel").addEventListener("click", closeModal);
    $("#modal-ok").addEventListener("click", () => {
      if (modalAction) modalAction();
    });
    $("#modal").addEventListener("click", (event) => {
      if (event.target === $("#modal")) closeModal();
    });
    $("#profile-close").addEventListener("click", closeProfile);
    $("#profile-modal").addEventListener("click", (event) => {
      if (event.target === $("#profile-modal")) closeProfile();
    });
    document.addEventListener("keydown", (event) => {
      if (event.key === "Escape") { closeModal(); closeProfile(); }
      if (event.key.toLowerCase() === "r" && !event.target.closest("input, textarea")) refresh();
    });
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) {
        clearInterval(state.timer);
      } else {
        refresh();
        state.timer = setInterval(refresh, 2500);
      }
    });
  }

  wire();
  const initial = location.hash.replace("#", "");
  if (titles[initial]) showView(initial);
  window.addEventListener("hashchange", () => {
    const name = location.hash.replace("#", "");
    if (titles[name]) showView(name);
  });
  refresh();
  state.timer = setInterval(refresh, 2500);
})();
