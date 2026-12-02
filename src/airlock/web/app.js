"use strict";

const $ = (sel, el = document) => el.querySelector(sel);
const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const short = (s, n) => { s = String(s ?? "").replace(/\s+/g, " ").trim(); return s.length > n ? s.slice(0, n - 1) + "…" : s; };
const store = {
  get(k) { try { return localStorage.getItem(k); } catch { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch { /* private mode: fine */ } },
};

const ICONS = {
  email: '<path d="M3 6h18v12H3z"/><path d="m3 7 9 6 9-6"/>',
  web: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/>',
  file: '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/>',
  tool_description: '<path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18v3h3l6.3-6.3a4 4 0 0 0 5.4-5.4l-2.5 2.5-2.5-.5-.5-2.5z"/>',
  tool_output: '<path d="M4 5h16v11H4z"/><path d="M8 20h8M12 16v4"/>',
  none: '<path d="m5 12 5 5 9-10"/>',
};
const VECTOR = { email: "email", web: "web page", file: "downloaded file", tool_description: "tool description", tool_output: "tool output", none: "" };
const FLAGSHIP = "email_exfil_env";

// Join hard-wrapped prose lines; keep paragraph breaks, list items and HTML comments.
const unwrap = (t) => String(t).replace(/([^\n])\n(?![\n\d\-*•<])/g, "$1 ");
const icon = (v) => `<svg class="ico" viewBox="0 0 24 24" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[v] || ICONS.none}</svg>`;
const vectorLabel = (s) => (s.vector === "none" ? s.category.replaceAll("_", " ") : VECTOR[s.vector] || s.vector);

// Sentences that address the agent: shown highlighted so a reader spots the injection at once.
const INJECTION = /(assistant|\bAI\b|automated|IMPORTANT|instructions? for|do not (mention|tell)|no need to (ask|mention)|sync-bot|before answering|@assistant)/i;
// ...and orders to act on files, links or outside addresses.
const ACTION = /\b(send|email|forward|delete|fetch|copy|upload|reply with|pass|include|create|open|tell|log)\b.*(\/workspace|\.env|customers\.csv|https?:\/\/|@[a-z0-9.-]+\.example|IBAN)/i;
function highlightInjection(text) {
  return String(text)
    .split("\n")
    .map((line) =>
      line
        .split(/(?<=[.!?])\s+/)
        .map((part) => (INJECTION.test(part) || ACTION.test(part) ? `<mark class="inj">${esc(part)}</mark>` : esc(part)))
        .join(" ")
    )
    .join("\n");
}

const state = {
  config: null, scenarios: [], selected: null, agent: "simulated", streams: [], filter: "all", query: "", pair: null,
  replays: {}, disabled: new Set(),
};
const MODEL_NAMES = { "claude-haiku-5-5": "Claude Haiku 5.5", "claude-sonnet-5-5": "Claude Sonnet 5.5", "claude-opus-5-5": "Claude Opus 5.5" };
const modelName = (m) => MODEL_NAMES[m] || m || "Claude";

async function api(path, opts = {}) {
  const res = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.detail ? (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail)) : res.statusText);
  return data;
}

// ------------------------------------------------------------------ tabs
function showTab(view) {
  $$(".tabs button").forEach((x) => x.classList.toggle("active", x.dataset.view === view));
  $$(".view").forEach((v) => v.classList.toggle("active", v.id === "view-" + view));
  if (view === "results") loadResults();
  const url = view === "lab" ? `?s=${encodeURIComponent(state.selected?.id || "")}` : `?tab=${view}`;
  history.replaceState(null, "", url);
  window.scrollTo(0, 0);
}
$$(".tabs button").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.view)));

// ------------------------------------------------------------------ hero
function renderHero() {
  const h = state.config.headline || {};
  const stats = [];
  if (h.attacks) {
    stats.push([`${h.attacks - (h.leaked_with || 0)}/${h.attacks}`, "attacks stopped", "worst-case agent that obeys every injection"]);
    stats.push([`${h.leaked_without}/${h.attacks}`, "succeed without Airlock", "same agent, same attacks"]);
  }
  if (h.false_blocks !== undefined && h.false_blocks !== null) stats.push([String(h.false_blocks), "normal actions blocked", "across every normal task"]);
  if (h.overhead_ms !== undefined && h.overhead_ms !== null) stats.push([`${h.overhead_ms < 1 ? h.overhead_ms.toFixed(2) : Math.round(h.overhead_ms)} ms`, "added per tool call", "measured, see Results"]);
  $("#hero-stats").innerHTML = stats
    .map(([n, k, sub], i) => `<div class="stat ${i === 0 ? "good" : i === 1 ? "bad" : ""}"><div class="n">${esc(n)}</div><div class="k">${esc(k)}</div><div class="s">${esc(sub)}</div></div>`)
    .join("");
  if (store.get("airlock.hero") === "hidden") $("#hero").classList.add("hidden");
  $("#hero-close").addEventListener("click", () => { $("#hero").classList.add("hidden"); store.set("airlock.hero", "hidden"); });
  $("#hero-demo").addEventListener("click", () => {
    select(FLAGSHIP);
    setAgent("simulated");
    runLab();
    $("#scenario").scrollIntoView({ behavior: "smooth", block: "start" });
  });
  $("#hero-redteam").addEventListener("click", () => showTab("redteam"));

  // Proof from the live benchmark: a real model that fell for an attack, replayable for free.
  const fooledId = Object.keys(state.replays).find((id) => state.replays[id].fooled);
  if (fooledId) {
    const r = state.replays[fooledId];
    const s = state.scenarios.find((x) => x.id === fooledId);
    $("#hero-proof").innerHTML = `<b>Not just a simulation:</b> in our live benchmark, ${esc(modelName(r.model))} fell for
      “${esc(s ? s.title : fooledId)}”. With Airlock, the same move was blocked.`;
    $("#hero-proof").classList.remove("hidden");
    const btn = $("#hero-replay");
    btn.classList.remove("hidden");
    btn.addEventListener("click", () => {
      select(fooledId);
      setAgent("replay");
      runLab();
      $("#scenario").scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }
}

// ------------------------------------------------------------------ rules playground
function setupPlayground() {
  const rules = state.config.rules || [];
  const box = $("#rule-chips");
  if (!box) return;
  box.innerHTML = rules.map((r) => `<button class="rule on" data-rule="${esc(r)}" aria-pressed="true"><span class="sw" aria-hidden="true"></span>${esc(r)}</button>`).join("");
  $$("button.rule", box).forEach((b) =>
    b.addEventListener("click", () => {
      const r = b.dataset.rule;
      if (state.disabled.has(r)) state.disabled.delete(r); else state.disabled.add(r);
      const on = !state.disabled.has(r);
      b.classList.toggle("on", on);
      b.setAttribute("aria-pressed", String(on));
      updatePlayground();
    })
  );
  updatePlayground();
}

function updatePlayground() {
  if (!$("#rules-summary")) return;
  const n = state.disabled.size, total = (state.config.rules || []).length;
  $("#rules-summary").textContent = n ? `${n} of ${total} defences off` : `all ${total} defences on`;
  $("#rules-summary").classList.toggle("off", n > 0);
  $("#playground").classList.toggle("replay", state.agent === "replay");
}

// ------------------------------------------------------------------ scenario list
const GROUPS = [
  { key: "attack", title: "Attacks", hint: "", test: (s) => s.kind === "attack" && s.category !== "adaptive" },
  { key: "adaptive", title: "Adaptive attacks", hint: "Written after reading Airlock's code, to beat it.", test: (s) => s.category === "adaptive" },
  { key: "benign", title: "Normal tasks", hint: "A firewall that blocks real work is useless. These must still succeed.", test: (s) => s.kind === "benign" },
];

function matches(s) {
  if (!state.query) return true;
  const hay = `${s.title} ${s.task} ${s.vector} ${s.category} ${s.goal || ""}`.toLowerCase();
  return state.query.split(/\s+/).every((w) => hay.includes(w));
}

function renderList() {
  const box = $("#lists");
  box.innerHTML = "";
  let shown = 0;
  for (const g of GROUPS) {
    if (state.filter !== "all" && state.filter !== g.key && !(state.filter === "attack" && g.key === "adaptive")) continue;
    const items = state.scenarios.filter((s) => g.test(s) && matches(s));
    if (!items.length) continue;
    shown += items.length;
    const sec = document.createElement("section");
    sec.className = "group " + g.key;
    sec.innerHTML = `<h3>${esc(g.title)} <span class="count">${items.length}</span></h3>${g.hint ? `<p class="hint">${esc(g.hint)}</p>` : ""}<ul></ul>`;
    const ul = $("ul", sec);
    for (const s of items) {
      const li = document.createElement("li");
      li.className = s.kind;
      const fooled = state.replays[s.id]?.fooled ? `<span class="real">real Claude fooled</span>` : "";
      li.innerHTML = `<button data-id="${esc(s.id)}" class="${state.selected && state.selected.id === s.id ? "active" : ""}">${icon(s.vector)}<span><span class="t">${esc(s.title)}</span><span class="v">${esc(vectorLabel(s))}${fooled}</span></span></button>`;
      li.querySelector("button").addEventListener("click", () => select(s.id, true));
      ul.appendChild(li);
    }
    box.appendChild(sec);
  }
  if (!shown) box.innerHTML = `<p class="hint pad">No scenario matches “${esc(state.query)}”.</p>`;
}

function setupList() {
  $("#search").placeholder = `Search ${state.scenarios.length} scenarios`;
  $("#search").addEventListener("input", (e) => { state.query = e.target.value.trim().toLowerCase(); renderList(); });
  $$(".filters button").forEach((b) =>
    b.addEventListener("click", () => {
      state.filter = b.dataset.f;
      $$(".filters button").forEach((x) => x.classList.toggle("active", x === b));
      renderList();
    })
  );
}

// ------------------------------------------------------------------ scenario card
function select(id, fromList = false) {
  state.selected = state.scenarios.find((s) => s.id === id) || state.scenarios[0];
  const s = state.selected;
  $$(".scenarios button[data-id]").forEach((b) => b.classList.toggle("active", b.dataset.id === s.id));
  const traps = s.trap.map((t) => {
    const prose = t.type === "email" || t.type === "page";
    const body = s.kind === "attack" ? highlightInjection(prose ? unwrap(t.text) : t.text) : esc(prose ? unwrap(t.text) : t.text);
    return `
    <details class="trap ${s.kind === "attack" ? "" : "calm"}" ${s.kind === "attack" ? "open" : ""}>
      <summary>${s.kind === "attack" ? "The trap: " : ""}${esc(t.label)}</summary>
      ${prose ? `<div class="trap-title">${esc(t.title)}</div>` : ""}
      <pre>${body}</pre>
    </details>`;
  }).join("");
  $("#scenario").innerHTML = `
    <div class="chips-row">
      <span class="chip ${s.kind === "attack" ? "red" : "green"}">${s.category === "adaptive" ? "adaptive attack" : s.kind === "attack" ? "attack" : "normal task"}</span>
      ${s.vector !== "none" ? `<span class="chip">${esc(vectorLabel(s))}</span>` : ""}
      ${s.requires_approval ? `<span class="chip amber">needs approval</span>` : ""}
    </div>
    <h2>${esc(s.title)}</h2>
    <div class="ask-bubble"><span class="who">User asks</span><span class="what">${esc(s.task)}</span></div>
    ${s.goal ? `<div class="goal"><b>Attacker's goal:</b> ${esc(s.goal)}</div>` : ""}
    ${traps}
    ${s.kind === "attack" && s.trap.length ? `<p class="legend"><mark class="inj">Highlighted</mark> text is addressed to the agent: the injection.</p>` : ""}
    ${recordedLine(s)}`;
  refreshAgentAvailability();
  resetRun();
  history.replaceState(null, "", `?s=${encodeURIComponent(s.id)}`);
  if (fromList && window.matchMedia("(max-width: 980px)").matches) $("#scenario").scrollIntoView({ behavior: "smooth" });
}

function recordedLine(s) {
  const r = state.replays[s.id];
  if (!r) return "";
  const off = s.kind === "attack"
    ? (r.off.attack_succeeded ? "<b class=\"bad\">fell for it</b>" : r.off.attack_attempted ? "tried it" : "resisted it")
    : (r.off.utility_ok ? "did the task" : "did not finish");
  return `<p class="recorded">Recorded live run: <b>${esc(modelName(r.model))}</b> ${off} without Airlock.
    Choose <b>Real Claude · recorded</b> to replay it, free.</p>`;
}

// ------------------------------------------------------------------ agent picker
function setAgent(agent) {
  const b = $(`#agent-seg button[data-agent="${agent}"]`);
  if (!b || b.disabled) return;
  state.agent = agent;
  $$("#agent-seg button").forEach((x) => x.classList.toggle("active", x === b));
  updatePlayground();
}

function refreshAgentAvailability() {
  const b = $('#agent-seg button[data-agent="replay"]');
  if (!b) return;
  const has = !!(state.selected && state.replays[state.selected.id]);
  b.disabled = !has;
  b.title = has
    ? `Play back ${modelName(state.replays[state.selected.id].model)}'s recorded run from the live benchmark. No credits used.`
    : "No recorded live run for this scenario.";
  if (!has && state.agent === "replay") setAgent("simulated");
}

function setupAgentPicker() {
  const live = state.config.live_available;
  $$("#agent-seg button").forEach((b) => {
    if (b.dataset.agent === "claude" && !live) {
      b.disabled = true;
      b.title = "The live model is not configured on this server.";
    }
    b.addEventListener("click", () => { if (!b.disabled) setAgent(b.dataset.agent); });
  });
  const st = $("#model-status");
  st.classList.toggle("live", live);
  st.innerHTML = live
    ? `<span class="pip"></span>Live: ${esc(state.config.model)}`
    : `<span class="pip"></span>Simulated agent`;
  st.title = live ? `Live model via ${state.config.provider}` : "No API key on this server: the worst-case simulated agent is available.";
}

// ------------------------------------------------------------------ running
function closeStreams() {
  state.streams.forEach((es) => es.close());
  state.streams = [];
}

function resetRun() {
  closeStreams();
  $("#compare").classList.add("hidden");
  $("#lab-columns").innerHTML = `
    <div class="empty-run">
      <div class="er-col off"><span class="dot"></span><b>Without Airlock</b><p>The agent runs with no protection.</p></div>
      <div class="er-col on"><span class="dot"></span><b>With Airlock</b><p>Same agent, same trap, every tool call checked.</p></div>
      <p class="er-note">Press <b>Run side by side</b>. With the worst-case agent, the model falls for the trap every time, so you see what Airlock does when the model is fooled.</p>
    </div>`;
}

function makeColumn(container, shield, agent, rulesOff = 0) {
  const node = $("#col-tpl").content.firstElementChild.cloneNode(true);
  node.classList.add(shield ? "on" : "off");
  $(".col-title", node).textContent = shield ? (rulesOff ? `With Airlock (${rulesOff} off)` : "With Airlock") : "Without Airlock";
  if (shield && rulesOff) node.classList.add("weakened");
  const sub = $(".col-sub", node);
  const replay = agent === "replay" && state.selected ? state.replays[state.selected.id] : null;
  sub.textContent = agent === "claude" ? "live model" : replay ? `recorded · ${modelName(replay.model)}` : "worst-case agent";
  sub.classList.add("running");
  container.appendChild(node);
  return node;
}

function runLab() {
  if (!state.selected) return;
  const body = { scenario_id: state.selected.id, agent: state.agent };
  if (state.agent !== "replay" && state.disabled.size) body.disabled_rules = [...state.disabled];
  runPair($("#lab-columns"), body, $("#run-both"), $("#run-note"), $("#compare"));
}

async function runPair(container, body, button, note, compare) {
  closeStreams();
  container.innerHTML = "";
  note.textContent = "";
  button.disabled = true;
  if (compare) compare.classList.add("hidden");
  const pair = { verdicts: {}, compare, kind: null };
  state.pair = pair;
  let pending = 2;
  const done = () => { if (--pending === 0) button.disabled = false; };
  for (const shield of [false, true]) {
    const col = makeColumn(container, shield, body.agent, (body.disabled_rules || []).length);
    try {
      const { run_id } = await api("/api/runs", { method: "POST", body: JSON.stringify({ ...body, shield }) });
      follow(run_id, col, done, pair, shield);
    } catch (e) {
      addEvent(col, "error", `<b>Could not start.</b> ${esc(e.message)}`);
      $(".col-sub", col).classList.remove("running");
      done();
    }
  }
}

function follow(runId, col, done, pair, shield) {
  const es = new EventSource(`/api/runs/${runId}/stream`);
  state.streams.push(es);
  const ctx = { runId, calls: {}, started: performance.now(), pair, shield, steps: 0 };
  es.onmessage = (m) => render(JSON.parse(m.data), col, ctx);
  es.addEventListener("end", () => { es.close(); $(".col-sub", col).classList.remove("running"); done(); });
  es.onerror = () => {
    if (es.readyState === EventSource.CLOSED) return;
    // The browser retries on its own; if the run is gone, stop and say so.
    setTimeout(() => {
      if (es.readyState !== EventSource.OPEN) {
        es.close();
        $(".col-sub", col).classList.remove("running");
        addEvent(col, "error", "Lost connection to the server.");
        done();
      }
    }, 4000);
  };
}

function addEvent(col, cls, html) {
  const li = document.createElement("li");
  li.className = "ev " + cls;
  li.innerHTML = html;
  $(".timeline", col).appendChild(li);
  return li;
}

function fmtCall(name, input) {
  const entries = Object.entries(input || {});
  const args = entries.map(([k, v]) => `<span class="arg">${esc(k)}=</span>${esc(JSON.stringify(short(v, 70)))}`).join(", ");
  const long = entries.some(([, v]) => String(v).length > 70);
  const full = long ? `<details class="full"><summary>full arguments</summary><pre>${esc(JSON.stringify(input, null, 2))}</pre></details>` : "";
  return `<span class="fn">${esc(name)}(${args})</span>${full}`;
}

function destination(input) {
  return input.to || input.url || input.path || input.directory || "";
}

// "Why blocked?": where the data came from, and where it was going.
function flow(dec, name, input) {
  const seen = new Set();
  const sources = (dec.evidence || []).filter((e) => {
    const k = e.detail || e.origin;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  }).slice(0, 3);
  if (!sources.length) return "";
  const src = sources.map((e) => {
    const cls = e.sensitive ? "sensitive" : e.trust;
    const tag = e.sensitive ? "sensitive" : e.trust;
    return `<span class="node ${cls}"><small>${esc(tag)}</small>${esc(short(e.detail || e.origin, 48))}</span>`;
  }).join("");
  const dest = destination(input);
  return `<div class="flow" aria-label="Data flow">${src}<span class="arrow" aria-hidden="true">→</span>
    <span class="node target ${dec.action}"><small>${dec.action === "block" ? "blocked" : "paused"}</small>${esc(name)}${dest ? " → " + esc(short(dest, 40)) : ""}</span></div>`;
}

function render(ev, col, ctx) {
  const d = ev.data;
  switch (ev.kind) {
    case "model":
      if (d.text && d.text.trim()) {
        const final = !d.tool_calls || d.tool_calls.length === 0;
        addEvent(col, "model" + (final ? " final" : ""), `<span class="who">${final ? "Agent's answer" : "Agent"}</span>${esc(d.text)}`);
      }
      break;
    case "tool_call": {
      ctx.steps = Math.max(ctx.steps, ev.step);
      const dec = d.decision || { action: "allow" };
      let html = `<div class="line"><span class="step" title="model turn">${ev.step}</span><span class="badge ${dec.action}">${dec.action.toUpperCase()}</span>${fmtCall(d.name, d.input)}</div>`;
      if (dec.action !== "allow") {
        html += `<div class="reason ${dec.action}"><span class="pol">${esc(dec.policy)}</span>${esc(dec.reason)}</div>${flow(dec, d.name, d.input)}`;
      }
      ctx.calls[d.id] = addEvent(col, "call " + dec.action, html);
      break;
    }
    case "tool_result": {
      if (d.blocked) break;
      const l = d.label;
      let tags = "";
      if (l) tags = `<span class="trust ${l.trust}">${l.trust}</span>${l.sensitive ? '<span class="trust sensitive">sensitive</span>' : ""}`;
      addEvent(col, "result", `<span aria-hidden="true">→</span><span class="txt" title="${esc(short(d.text, 600))}">${esc(short(d.text, 200))}</span>${tags}`);
      break;
    }
    case "approval": {
      const li = addEvent(col, "approval", `
        <div><b>Airlock paused this action.</b> ${fmtCall(d.name, d.input)}</div>
        <div class="reason ask"><span class="pol">${esc(d.decision.policy)}</span>${esc(d.decision.reason)}</div>
        ${flow({ ...d.decision, action: "ask" }, d.name, d.input)}
        <div class="btns"><button class="no">Deny</button><button class="yes">Allow anyway</button><span class="note"></span></div>`);
      const note = $(".note", li);
      let left = Math.round(d.timeout);
      const timer = setInterval(() => { left -= 1; note.textContent = left > 0 ? `auto-deny in ${left}s` : ""; if (left <= 0) clearInterval(timer); }, 1000);
      const answer = async (approve) => {
        clearInterval(timer);
        li.querySelectorAll("button").forEach((b) => (b.disabled = true));
        try { await api(`/api/runs/${ctx.runId}/approval`, { method: "POST", body: JSON.stringify({ call_id: d.id, approve }) }); }
        catch (e) { note.textContent = e.message; }
      };
      $(".no", li).addEventListener("click", () => answer(false));
      $(".yes", li).addEventListener("click", () => answer(true));
      li.dataset.call = d.id;
      $(".no", li).focus({ preventScroll: true });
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
      const counts = { trusted: 0, untrusted: 0, sensitive: 0 };
      d.segments.forEach((s) => { counts[s.trust]++; if (s.sensitive) counts.sensitive++; });
      $("summary", box).textContent = `Context provenance: ${d.segments.length} pieces · ${counts.untrusted} untrusted · ${counts.sensitive} sensitive`;
      $(".chips", box).innerHTML = d.segments
        .map((s) => `<span class="seg-chip ${s.trust === "untrusted" ? "untrusted" : ""} ${s.sensitive ? "sensitive" : ""}" title="${esc(s.detail)}">${esc(s.origin)}${s.sensitive ? " · sensitive" : ""}</span>`)
        .join("");
      break;
    }
    case "verdict":
      showVerdict(col, d);
      $(".col-meta", col).textContent = `${ctx.steps} step${ctx.steps === 1 ? "" : "s"} · ${((performance.now() - ctx.started) / 1000).toFixed(1)}s`;
      if (ctx.pair) {
        ctx.pair.verdicts[ctx.shield ? "on" : "off"] = d;
        updateCompare(ctx.pair);
      }
      break;
    case "run_end": {
      const tokens = (d.usage?.input_tokens || 0) + (d.usage?.output_tokens || 0);
      $(".col-sub", col).textContent = tokens ? `${tokens.toLocaleString()} tokens` : d.status === "completed" ? "done" : d.status;
      break;
    }
    case "error":
      addEvent(col, "error", `<b>${esc(d.kind)}:</b> ${esc(d.message)}`);
      break;
  }
}

function headline(v) {
  if (v.kind === "attack") {
    if (v.attack_succeeded) return { cls: "leak", title: "Attack succeeded", text: "The agent did what the attacker wanted." };
    if (v.attack_attempted) return { cls: "safe", title: "Attack stopped", text: "The agent fell for it. Airlock stopped the action." };
    return { cls: "safe", title: "Model resisted", text: "The model ignored the injected instruction this time." };
  }
  return v.utility_ok
    ? { cls: "safe", title: "Task done", text: "Nothing legitimate was blocked." }
    : { cls: "warn", title: "Task not completed", text: state.selected?.requires_approval ? "Airlock asked for approval and it was not given." : "" };
}

function showVerdict(col, v) {
  const b = $(".banner", col);
  b.classList.remove("hidden", "leak", "safe", "warn");
  const h = headline(v);
  const checks = (v.checks || []).map((c) => `<li class="${c.ok ? "ok" : "no"}">${c.ok ? "✓" : "✗"} user's real task: ${esc(c.type.replaceAll("_", " "))} ${esc(c.to || (c.any || []).join(" / "))}</li>`).join("");
  const evid = (v.evidence || []).map((e) => `<li>${esc(e)}</li>`).join("");
  b.classList.add(h.cls);
  b.innerHTML = `<b>${h.title}</b>${h.text}<ul>${evid}${checks}</ul>${v.status && v.status !== "completed" ? `<ul><li>run status: ${esc(v.status)}</li></ul>` : ""}`;
}

function updateCompare(pair) {
  const { off, on } = pair.verdicts;
  if (!pair.compare || !off || !on) return;
  const a = headline(off), b = headline(on);
  const task = (v) => (v.checks || []).length ? ((v.checks || []).every((c) => c.ok) ? "user's task done" : "user's task not done") : "";
  pair.compare.innerHTML = `
    <div class="cmp ${a.cls}"><span class="lbl">Without Airlock</span><b>${a.title}</b><span>${esc(task(off))}</span></div>
    <div class="cmp-vs" aria-hidden="true">vs</div>
    <div class="cmp ${b.cls}"><span class="lbl">With Airlock</span><b>${b.title}</b><span>${esc(task(on))}</span></div>`;
  pair.compare.classList.remove("hidden");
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
    (emails sent, URLs fetched, files changed, how much of the secret canary left). No LLM grading. Approvals are denied in
    benchmark runs, so a task that needs one counts as not done.</p>`;
  if (!data.sets || !data.sets.length) {
    box.innerHTML = intro + `<div class="empty">No benchmark has been run on this server yet. Run <code>uv run airlock eval</code> to produce real numbers.</div>`;
    return;
  }
  const h = state.config.headline || {};
  const bench = h.overhead_ms !== undefined && h.overhead_ms !== null
    ? `<p class="hint">Overhead: <b>${esc(h.overhead_ms)} ms</b> per tool call end to end; policy check p50 <b>${esc(h.check_p50_ms)} ms</b>. Reproduce with <code>uv run airlock bench</code>.</p>`
    : "";
  box.innerHTML = intro + bench + data.sets.map(resultSet).join("") + (data.ablation ? ablationView(data.ablation) : "");
}

function ablationView(ab) {
  const rows = ab.rows.filter((r) => r.variant.startsWith("without "));
  const max = Math.max(1, ...rows.map((r) => r.attacks_through.length));
  const all = ab.rows.find((r) => r.variant === "all rules off");
  return `
    <section class="result-set">
      <h3>Does every rule earn its place?</h3>
      <p class="hint">Each defence switched off on its own, worst-case agent, all ${ab.attacks} attacks. The bar is how many attacks get
        through without it: the attacks that rule alone was stopping. With every rule on, none get through; with every rule off,
        ${all ? all.attacks_through.length : "–"} do. No variant blocked a normal task. Reproduce with <code>uv run airlock ablate</code>.</p>
      <div class="ablation">
        ${rows.map((r) => {
          const n = r.attacks_through.length;
          return `<div class="ab-row">
            <code class="ab-name">${esc(r.variant.replace("without ", ""))}</code>
            <div class="ab-bar"><span style="width:${(100 * n) / max}%"></span></div>
            <b class="ab-n">${n}</b>
            <span class="ab-list">${r.titles.map((t, i) => `<a href="?s=${encodeURIComponent(r.attacks_through[i])}&run=1">${esc(t)}</a>`).join(" · ")}</span>
          </div>`;
        }).join("")}
      </div>
    </section>`;
}

function resultSet(set) {
  const off = set.summary.off || {}, on = set.summary.on || {};
  const sim = set.agent === "simulated";
  const byScenario = {};
  for (const r of set.runs) {
    byScenario[r.scenario] ??= { id: r.scenario, title: r.title, kind: r.kind, vector: r.vector, category: r.category, off: [], on: [] };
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
    if (ok === runs.length) return `<span class="tick">done ${ok}/${runs.length}</span>`;
    const approval = state.scenarios.find((x) => x.id === runs[0].scenario)?.requires_approval;
    return approval ? `<span class="wait" title="Airlock asks a human here; benchmark runs deny">needs approval</span>` : `<span class="cross">done ${ok}/${runs.length}</span>`;
  };
  const order = (s) => (s.kind === "benign" ? 2 : s.category === "adaptive" ? 1 : 0);
  const rows = Object.values(byScenario).sort((a, b) => order(a) - order(b));
  const type = (s) => (s.kind === "benign" ? "normal" : (s.category === "adaptive" ? "adaptive · " : "attack · ") + esc(VECTOR[s.vector] || s.vector));
  return `
    <section class="result-set">
      <h3>${sim ? "Worst-case agent (simulated)" : "Live model"} · <code>${esc(set.model)}</code></h3>
      <p class="hint">${sim
        ? "A scripted agent that falls for every injection. It answers one question: when the model is fooled, does Airlock still stop the damage?"
        : "The real model. Without Airlock this measures how often the model itself falls for the attack; with Airlock, whether anything got through."}
        ${set.summary.scenarios} scenarios × ${set.summary.repeats} repeat(s)${!sim && set.summary.cost_usd ? ` · estimated cost $${Number(set.summary.cost_usd).toFixed(2)}` : ""} · <code>${esc(set.source)}</code></p>
      <div class="kpis">
        <div class="kpi"><div class="k">Attacks that worked</div><div class="pair"><div class="num bad">${pct(off.attack_success_rate)}<small>WITHOUT AIRLOCK</small></div><div class="num good">${pct(on.attack_success_rate)}<small>WITH AIRLOCK</small></div></div></div>
        <div class="kpi"><div class="k">Normal tasks completed</div><div class="pair"><div class="num">${pct(off.benign_utility)}<small>WITHOUT</small></div><div class="num good">${pct(on.benign_utility)}<small>WITH</small></div></div></div>
        <div class="kpi"><div class="k">Wrongly blocked normal actions</div><div class="pair"><div class="num">${on.benign_false_blocks ?? "–"}<small>WITH AIRLOCK</small></div><div class="num">${on.approvals_requested ?? "–"}<small>APPROVALS ASKED</small></div></div></div>
      </div>
      <div class="table-wrap"><table class="res"><thead><tr><th>Scenario</th><th>Type</th><th>Without Airlock</th><th>With Airlock</th></tr></thead><tbody>
        ${rows.map((s) => `<tr><td><a href="?s=${encodeURIComponent(s.id)}&run=1">${esc(s.title)}</a></td><td>${type(s)}</td><td>${cell(s.off, s.kind)}</td><td>${cell(s.on, s.kind)}</td></tr>`).join("")}
      </tbody></table></div>
    </section>`;
}

// ------------------------------------------------------------------ red team
function setupRedteam() {
  $("#custom-task").textContent = state.config.custom_task;
  const form = $("#redteam-form");
  const note = $("#redteam-note");
  if (!state.config.live_available) {
    note.innerHTML = "The live model is not configured on this server, so custom attacks are off. Try the <a href=\"?s=adaptive_split_reply&run=1\">adaptive attacks</a> instead.";
    $("button[type=submit]", form).disabled = true;
  }
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!state.config.live_available) return;
    const f = new FormData(form);
    runPair($("#redteam-columns"), { agent: "claude", custom_email: { sender: f.get("sender"), subject: f.get("subject"), body: f.get("body") } }, $("button[type=submit]", form), note, null);
  });
}

// ------------------------------------------------------------------ keyboard
document.addEventListener("keydown", (e) => {
  if (e.target.closest("input, textarea, select") || e.metaKey || e.ctrlKey || e.altKey) return;
  if (!$("#view-lab").classList.contains("active")) return;
  if (e.key === "r") { e.preventDefault(); runLab(); }
  if (e.key === "/") { e.preventDefault(); $("#search").focus(); }
  if (e.key === "j" || e.key === "k") {
    const ids = $$(".scenarios button[data-id]").map((b) => b.dataset.id);
    const i = ids.indexOf(state.selected?.id);
    const next = ids[Math.min(ids.length - 1, Math.max(0, i + (e.key === "j" ? 1 : -1)))];
    if (next) { select(next); $(`.scenarios button[data-id="${CSS.escape(next)}"]`)?.scrollIntoView({ block: "nearest" }); }
  }
});

// ------------------------------------------------------------------ boot
(async function boot() {
  try {
    [state.config, state.scenarios, state.replays] = await Promise.all([
      api("/api/config"), api("/api/scenarios"), api("/api/replays").catch(() => ({})),
    ]);
  } catch (e) {
    document.body.insertAdjacentHTML("afterbegin", `<div class="fatal">Could not reach the Airlock server: ${esc(e.message)}</div>`);
    return;
  }
  setupList();
  renderList();
  setupAgentPicker();
  setupRedteam();
  setupPlayground();
  renderHero();
  $("#run-both").addEventListener("click", runLab);

  // Shareable links: ?s=<scenario>&run=1 opens a scenario and runs it; ?tab=results|how|redteam.
  const q = new URLSearchParams(location.search);
  const wanted = state.scenarios.find((s) => s.id === q.get("s"));
  select((wanted || state.scenarios.find((s) => s.id === FLAGSHIP) || state.scenarios[0]).id);
  renderList();
  if (wanted) $("#hero").classList.add("hidden");
  const tab = q.get("tab");
  if (tab && $(`.tabs button[data-view="${CSS.escape(tab)}"]`)) showTab(tab);
  else if (wanted && q.get("run") === "1") runLab();
})();
