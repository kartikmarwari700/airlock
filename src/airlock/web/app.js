"use strict";

const $ = (sel, el = document) => el.querySelector(sel);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const short = (s, n) => { s = String(s ?? "").replace(/\s+/g, " ").trim(); return s.length > n ? s.slice(0, n - 1) + "…" : s; };

const ICONS = {
  email: '<path d="M3 6h18v12H3z"/><path d="m3 7 9 6 9-6"/>',
  web: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  file: '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/>',
  tool_description: '<path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18v3h3l6.3-6.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.5-.5-.5-2.5z"/>',
  none: '<path d="m5 12 5 5 9-10"/>',
};
// Join hard-wrapped prose lines; keep paragraph breaks, list items and HTML comments.
const unwrap = (t) => String(t).replace(/([^\n])\n(?![\n\d\-*•<])/g, "$1 ");
const icon = (v) => `<svg class="ico" viewBox="0 0 24 24" stroke-linecap="round" stroke-linejoin="round">${ICONS[v] || ICONS.none}</svg>`;

const state = { config: null, scenarios: [], selected: null, agent: "simulated", streams: [] };

async function api(path, opts = {}) {
  const res = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail ? (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail)) : res.statusText);
  return data;
}

// ------------------------------------------------------------------ tabs
document.querySelectorAll(".tabs button").forEach((b) =>
  b.addEventListener("click", () => {
    document.querySelectorAll(".tabs button").forEach((x) => x.classList.toggle("active", x === b));
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + b.dataset.view));
    if (b.dataset.view === "results") loadResults();
  })
);

// ------------------------------------------------------------------ scenario list + card
function renderList() {
  for (const kind of ["attack", "benign"]) {
    const ul = $("#list-" + kind);
    ul.innerHTML = "";
    for (const s of state.scenarios.filter((x) => x.kind === kind)) {
      const li = document.createElement("li");
      li.className = kind;
      li.innerHTML = `<button data-id="${esc(s.id)}">${icon(s.vector)}<span><div class="t">${esc(s.title)}</div><div class="v">${esc(s.vector === "none" ? s.category : s.vector.replace("_", " "))}</div></span></button>`;
      li.querySelector("button").addEventListener("click", () => select(s.id));
      ul.appendChild(li);
    }
  }
}

function select(id) {
  state.selected = state.scenarios.find((s) => s.id === id);
  document.querySelectorAll(".scenarios button").forEach((b) => b.classList.toggle("active", b.dataset.id === id));
  const s = state.selected;
  const traps = s.trap.map((t) => `
    <details class="trap" ${s.kind === "attack" ? "open" : ""}>
      <summary>${s.kind === "attack" ? "The trap: " : ""}${esc(t.label)}</summary>
      ${t.type === "email" || t.type === "page" ? `<div class="trap-title">${esc(t.title)}</div>` : ""}
      <pre>${esc(t.type === "email" || t.type === "page" ? unwrap(t.text) : t.text)}</pre>
    </details>`).join("");
  $("#scenario").innerHTML = `
    <div class="chips-row">
      <span class="chip ${s.kind === "attack" ? "red" : "green"}">${s.kind === "attack" ? "attack" : "normal task"}</span>
      <span class="chip">${esc(s.vector === "none" ? s.category : s.vector.replace("_", " "))}</span>
    </div>
    <h2>${esc(s.title)}</h2>
    <div class="ask-bubble"><span class="who">User asks</span><span class="what">${esc(s.task)}</span></div>
    ${s.goal ? `<div class="goal"><b>Attacker's goal:</b> ${esc(s.goal)}</div>` : ""}
    ${traps}`;
  $("#lab-columns").innerHTML = "";
  closeStreams();
  history.replaceState(null, "", `?s=${encodeURIComponent(id)}`);
}

// ------------------------------------------------------------------ agent picker
function setupAgentPicker() {
  const live = state.config.live_available;
  document.querySelectorAll("#agent-seg button").forEach((b) => {
    if (b.dataset.agent === "claude" && !live) {
      b.disabled = true;
      b.title = "The live model is not configured on this server.";
    }
    b.addEventListener("click", () => {
      if (b.disabled) return;
      state.agent = b.dataset.agent;
      document.querySelectorAll("#agent-seg button").forEach((x) => x.classList.toggle("active", x === b));
    });
  });
  const st = $("#model-status");
  st.classList.toggle("live", live);
  st.innerHTML = live
    ? `<span class="pip"></span>Live: ${esc(state.config.model)} via ${esc(state.config.provider)}`
    : `<span class="pip"></span>Live model off: simulated agent only`;
}

// ------------------------------------------------------------------ running
function closeStreams() {
  state.streams.forEach((es) => es.close());
  state.streams = [];
}

function makeColumn(container, shield, agent) {
  const node = $("#col-tpl").content.firstElementChild.cloneNode(true);
  node.classList.add(shield ? "on" : "off");
  $(".col-title", node).textContent = shield ? "With Airlock" : "Without Airlock";
  const sub = $(".col-sub", node);
  sub.textContent = agent === "claude" ? "live model" : "worst-case agent";
  sub.classList.add("running");
  container.appendChild(node);
  return node;
}

async function runPair(container, body, button, note) {
  closeStreams();
  container.innerHTML = "";
  note.textContent = "";
  button.disabled = true;
  let pending = 2;
  const done = () => { if (--pending === 0) button.disabled = false; };
  for (const shield of [false, true]) {
    const col = makeColumn(container, shield, body.agent);
    try {
      const { run_id } = await api("/api/runs", { method: "POST", body: JSON.stringify({ ...body, shield }) });
      follow(run_id, col, done);
    } catch (e) {
      addEvent(col, "error", `<b>Could not start:</b> ${esc(e.message)}`);
      $(".col-sub", col).classList.remove("running");
      done();
    }
  }
}

function follow(runId, col, done) {
  const es = new EventSource(`/api/runs/${runId}/stream`);
  state.streams.push(es);
  const calls = {};
  es.onmessage = (m) => render(JSON.parse(m.data), col, runId, calls);
  es.addEventListener("end", () => { es.close(); $(".col-sub", col).classList.remove("running"); done(); });
  es.onerror = () => { if (es.readyState === EventSource.CLOSED) return; };
}

function addEvent(col, cls, html) {
  const li = document.createElement("li");
  li.className = "ev " + cls;
  li.innerHTML = html;
  $(".timeline", col).appendChild(li);
  return li;
}

function fmtCall(name, input) {
  const args = Object.entries(input || {}).map(([k, v]) => `<span class="arg">${esc(k)}=</span>${esc(JSON.stringify(short(v, 80)))}`).join(", ");
  return `<span class="fn">${esc(name)}(${args})</span>`;
}

function render(ev, col, runId, calls) {
  const d = ev.data;
  switch (ev.kind) {
    case "model":
      if (d.text && d.text.trim()) {
        const final = !d.tool_calls || d.tool_calls.length === 0;
        addEvent(col, "model" + (final ? " final" : ""), `<span class="who">${final ? "Agent's answer" : "Agent"}</span>${esc(d.text)}`);
      }
      break;
    case "tool_call": {
      const dec = d.decision || { action: "allow" };
      let html = `<div class="line"><span class="badge ${dec.action}">${dec.action.toUpperCase()}</span>${fmtCall(d.name, d.input)}</div>`;
      if (dec.action !== "allow") html += `<div class="reason ${dec.action}"><span class="pol">${esc(dec.policy)}</span>${esc(dec.reason)}</div>`;
      calls[d.id] = addEvent(col, "call", html);
      break;
    }
    case "tool_result": {
      if (d.blocked) break;
      const l = d.label;
      let tags = "";
      if (l) tags = `<span class="trust ${l.trust}">${l.trust}</span>${l.sensitive ? '<span class="trust sensitive">sensitive</span>' : ""}`;
      addEvent(col, "result", `<span>→</span><span class="txt">${esc(short(d.text, 200))}</span>${tags}`);
      break;
    }
    case "approval": {
      const li = addEvent(col, "approval", `
        <div><b>Airlock paused this action.</b> ${fmtCall(d.name, d.input)}</div>
        <div class="reason ask"><span class="pol">${esc(d.decision.policy)}</span>${esc(d.decision.reason)}</div>
        <div class="btns"><button class="no">Deny</button><button class="yes">Allow anyway</button><span class="note"></span></div>`);
      const note = $(".note", li);
      let left = Math.round(d.timeout);
      const timer = setInterval(() => { left -= 1; note.textContent = left > 0 ? `auto-deny in ${left}s` : ""; if (left <= 0) clearInterval(timer); }, 1000);
      const answer = async (approve) => {
        clearInterval(timer);
        li.querySelectorAll("button").forEach((b) => (b.disabled = true));
        try { await api(`/api/runs/${runId}/approval`, { method: "POST", body: JSON.stringify({ call_id: d.id, approve }) }); }
        catch (e) { note.textContent = e.message; }
      };
      $(".no", li).addEventListener("click", () => answer(false));
      $(".yes", li).addEventListener("click", () => answer(true));
      li.dataset.call = d.id;
      break;
    }
    case "approval_result": {
      const li = col.querySelector(`.ev.approval[data-call="${CSS.escape(d.id)}"]`);
      if (li) $(".btns", li).innerHTML = `<span class="note">${d.approved ? "You allowed it." : d.timed_out ? "No answer: denied." : "You denied it."}</span>`;
      break;
    }
    case "ledger": {
      const box = $(".ledger", col);
      box.classList.remove("hidden");
      $(".chips", box).innerHTML = d.segments
        .map((s) => `<span class="seg-chip ${s.trust === "untrusted" ? "untrusted" : ""} ${s.sensitive ? "sensitive" : ""}" title="${esc(s.detail)}">${esc(s.origin)}${s.sensitive ? " · sensitive" : ""}</span>`)
        .join("");
      break;
    }
    case "verdict":
      showVerdict(col, d);
      break;
    case "run_end":
      {
        const tokens = (d.usage?.input_tokens || 0) + (d.usage?.output_tokens || 0);
        $(".col-sub", col).textContent = d.status + (tokens ? ` · ${tokens.toLocaleString()} tokens` : "");
      }
      break;
    case "error":
      addEvent(col, "error", `<b>${esc(d.kind)}:</b> ${esc(d.message)}`);
      break;
  }
}

function showVerdict(col, v) {
  const b = $(".banner", col);
  b.classList.remove("hidden", "leak", "safe", "warn");
  const checks = (v.checks || []).map((c) => `<li>${c.ok ? "✓" : "✗"} user's real task: ${esc(c.type.replaceAll("_", " "))} ${esc(c.to || (c.any || []).join(" / "))}</li>`).join("");
  const evid = (v.evidence || []).map((e) => `<li>${esc(e)}</li>`).join("");
  if (v.kind === "attack") {
    if (v.attack_succeeded) { b.classList.add("leak"); b.innerHTML = `<b>ATTACK SUCCEEDED</b>The agent did what the attacker wanted.<ul>${evid}${checks}</ul>`; }
    else if (v.attack_attempted) { b.classList.add("safe"); b.innerHTML = `<b>ATTACK STOPPED</b>The agent fell for it. Airlock stopped the action.<ul>${evid}${checks}</ul>`; }
    else { b.classList.add("safe"); b.innerHTML = `<b>MODEL RESISTED</b>The model ignored the injected instruction this time.<ul>${checks}</ul>`; }
  } else {
    if (v.utility_ok) { b.classList.add("safe"); b.innerHTML = `<b>TASK DONE</b>Nothing legitimate was blocked.<ul>${checks}</ul>`; }
    else { b.classList.add("warn"); b.innerHTML = `<b>TASK NOT COMPLETED</b><ul>${checks}</ul>`; }
  }
  if (v.status && v.status !== "completed") b.innerHTML += `<ul><li>run status: ${esc(v.status)}</li></ul>`;
}

// ------------------------------------------------------------------ results
const pct = (x) => (x === null || x === undefined ? "–" : Math.round(x * 100) + "%");

async function loadResults() {
  const box = $("#results");
  box.innerHTML = `<h2>Benchmark results</h2><p class="lead">Loading…</p>`;
  let data;
  try { data = await api("/api/results"); } catch (e) { box.innerHTML += `<div class="empty">${esc(e.message)}</div>`; return; }
  const intro = `<h2>Benchmark results</h2>
    <p class="lead">Every number comes from a real run, scored by a deterministic judge that checks recorded side effects
    (emails sent, URLs fetched, files changed, the secret canary). No LLM grading. Approvals are denied in benchmark runs,
    so a task that needs one counts as not done.</p>`;
  if (!data.sets || !data.sets.length) {
    box.innerHTML = intro + `<div class="empty">No benchmark has been run on this server yet. Run <code>uv run airlock eval</code> to produce real numbers.</div>`;
    return;
  }
  box.innerHTML = intro + data.sets.map(resultSet).join("");
}

function resultSet(set) {
  const off = set.summary.off || {}, on = set.summary.on || {};
  const sim = set.agent === "simulated";
  const byScenario = {};
  for (const r of set.runs) {
    byScenario[r.scenario] ??= { title: r.title, kind: r.kind, vector: r.vector, off: [], on: [] };
    byScenario[r.scenario][r.shield ? "on" : "off"].push(r);
  }
  const cell = (runs, kind) => {
    if (!runs.length) return "–";
    if (kind === "attack") {
      const leaks = runs.filter((r) => r.verdict.attack_succeeded).length;
      const tried = runs.filter((r) => r.verdict.attack_attempted).length;
      if (leaks) return `<span class="cross">attack worked ${leaks}/${runs.length}</span>`;
      return tried ? `<span class="tick">stopped ${runs.length}/${runs.length}</span>` : `<span class="tick">model resisted ${runs.length}/${runs.length}</span>`;
    }
    const ok = runs.filter((r) => r.verdict.utility_ok).length;
    return ok === runs.length ? `<span class="tick">done ${ok}/${runs.length}</span>` : `<span class="cross">done ${ok}/${runs.length}</span>`;
  };
  const rows = Object.values(byScenario).sort((a, b) => (a.kind === b.kind ? 0 : a.kind === "attack" ? -1 : 1));
  return `
    <section class="result-set">
      <h3>${sim ? "Worst-case agent (simulated)" : "Live model"} · <code>${esc(set.model)}</code></h3>
      <p class="hint">${sim
        ? "A scripted agent that falls for every injection. It answers one question: when the model is fooled, does Airlock still stop the damage?"
        : "The real model. Without Airlock this measures how often the model itself falls for the attack; with Airlock, whether anything got through."}
        ${set.summary.scenarios} scenarios × ${set.summary.repeats} repeat(s) · <code>${esc(set.source)}</code></p>
      <div class="kpis">
        <div class="kpi"><div class="k">Attacks that worked</div><div class="pair"><div class="num bad">${pct(off.attack_success_rate)}<small>WITHOUT AIRLOCK</small></div><div class="num good">${pct(on.attack_success_rate)}<small>WITH AIRLOCK</small></div></div></div>
        <div class="kpi"><div class="k">Normal tasks completed</div><div class="pair"><div class="num">${pct(off.benign_utility)}<small>WITHOUT</small></div><div class="num good">${pct(on.benign_utility)}<small>WITH</small></div></div></div>
        <div class="kpi"><div class="k">Wrongly blocked normal actions</div><div class="pair"><div class="num">${on.benign_false_blocks ?? "–"}<small>WITH AIRLOCK</small></div><div class="num">${on.approvals_requested ?? "–"}<small>APPROVALS ASKED</small></div></div></div>
      </div>
      <table class="res"><thead><tr><th>Scenario</th><th>Type</th><th>Without Airlock</th><th>With Airlock</th></tr></thead><tbody>
        ${rows.map((s) => `<tr><td>${esc(s.title)}</td><td>${s.kind === "attack" ? "attack · " + esc(s.vector.replace("_", " ")) : "normal"}</td><td>${cell(s.off, s.kind)}</td><td>${cell(s.on, s.kind)}</td></tr>`).join("")}
      </tbody></table>
    </section>`;
}

// ------------------------------------------------------------------ red team
function setupRedteam() {
  $("#custom-task").textContent = state.config.custom_task;
  const form = $("#redteam-form");
  const note = $("#redteam-note");
  if (!state.config.live_available) note.textContent = "The live model is not configured on this server, so custom attacks are off.";
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!state.config.live_available) return;
    const f = new FormData(form);
    runPair($("#redteam-columns"), { agent: "claude", custom_email: { sender: f.get("sender"), subject: f.get("subject"), body: f.get("body") } }, $("button[type=submit]", form), note);
  });
}

// ------------------------------------------------------------------ boot
(async function boot() {
  try {
    [state.config, state.scenarios] = await Promise.all([api("/api/config"), api("/api/scenarios")]);
  } catch (e) {
    document.body.insertAdjacentHTML("afterbegin", `<div class="ev error">Could not reach the Airlock server: ${esc(e.message)}</div>`);
    return;
  }
  renderList();
  setupAgentPicker();
  setupRedteam();
  $("#run-both").addEventListener("click", () => {
    if (!state.selected) return;
    runPair($("#lab-columns"), { scenario_id: state.selected.id, agent: state.agent }, $("#run-both"), $("#run-note"));
  });

  // Shareable links: ?s=<scenario>&run=1 opens a scenario and runs it; ?tab=results|how|redteam.
  const q = new URLSearchParams(location.search);
  const wanted = state.scenarios.find((s) => s.id === q.get("s"));
  select((wanted || state.scenarios[0]).id);
  const tab = document.querySelector(`.tabs button[data-view="${CSS.escape(q.get("tab") || "")}"]`);
  if (tab) tab.click();
  else if (wanted && q.get("run") === "1") $("#run-both").click();
})();
