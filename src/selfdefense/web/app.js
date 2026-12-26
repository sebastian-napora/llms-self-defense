"use strict";
// Everything shown here may be attacker-written text, so nodes are only ever built with
// createElement and text nodes. innerHTML is never used.

const $app = document.getElementById("app"), $tip = document.getElementById("tip"), $toast = document.getElementById("toast");
let me = null, timer = null, generation = 0;

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (k === "width") el.style.width = v;
    else if (k in el && typeof v !== "string") el[k] = v;
    else el.setAttribute(k, v);
  }
  el.append(...kids.flat(3).filter(k => k !== null && k !== undefined && k !== false).map(k => k instanceof Node ? k : String(k)));
  return el;
}
function svg(tag, attrs, ...kids) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) k.startsWith("on") ? el.addEventListener(k.slice(2), v) : el.setAttribute(k, v);
  el.append(...kids.flat());
  return el;
}
async function api(path, body, method) {
  const res = await fetch(path, {
    method: method || (body === undefined ? "GET" : "POST"), credentials: "same-origin",
    headers: { "X-Requested-With": "dashboard", ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401 && me) { me = null; showLogin("Your session ended. Sign in again."); throw new Error("signed out"); }
  const data = (res.headers.get("content-type") || "").includes("json") ? await res.json() : await res.text();
  if (!res.ok) throw new Error(typeof data.detail === "string" ? data.detail : `Request failed (${res.status})`);
  return data;
}
function toast(msg) { $toast.textContent = msg; $toast.hidden = false; clearTimeout(toast.t); toast.t = setTimeout(() => { $toast.hidden = true; }, 5000); }
const act = fn => async ev => {
  const btn = ev && ev.currentTarget; if (btn && "disabled" in btn) btn.disabled = true;
  try { await fn(ev); } catch (e) { toast(e.message); } finally { if (btn && "disabled" in btn) btn.disabled = false; }
};
const pct = (a, b) => b ? `${Math.round(100 * a / b)}%` : "–";
const when = e => new Date(e * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
const SEV = ["", "Info", "Low", "Medium", "High", "Critical"];
const sev = n => h("span", { class: `sev s${n}` }, SEV[n]);
const state = (cls, text) => h("span", { class: `state ${cls}` }, text);
const OUT = { blocked: ["bad", "Blocked"], allowed: ["ok", "Allowed"], contained: ["bad", "Contained"], approval: ["warn", "Needs approval"], error: ["warn", "Error"], released: ["ok", "Released"], ok: ["", "OK"] };
const outcome = o => state(...(OUT[o] || ["", o]));
const tags = list => list.map(t => h("span", { class: "tag", title: t.name || "" }, t.id || t));
const card = (title, ...kids) => h("section", { class: "card" }, title && h("h2", {}, title), kids);
const table = (cols, rows, empty) => rows.length
  ? h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, cols.map(c => h("th", { class: c.startsWith("#") ? "num" : null }, c.replace(/^#/, ""))))), h("tbody", {}, rows)))
  : h("p", { class: "muted" }, empty);
const clickRow = (fn, ...cells) => h("tr", { class: "click", tabindex: "0", onclick: fn, onkeydown: e => { if (e.key === "Enter") fn(e); } }, cells);
const td = (cls, ...kids) => h("td", { class: cls }, kids);
function modal(title, ...kids) {
  const d = h("dialog", {}, h("div", { class: "head" }, h("h1", {}, title), h("button", { onclick: () => d.close() }, "Close")), kids);
  d.addEventListener("close", () => d.remove()); document.body.append(d); d.showModal(); return d;
}
function ask(title, label, button, danger) {
  return new Promise(done => {
    let result = null; const input = h("textarea", { "aria-label": label, maxlength: "500" });
    const d = modal(title, h("p", { class: "muted" }, label), input, h("div", { class: "row" },
      h("button", { class: danger ? "danger" : "primary", onclick: () => { if (input.value.trim().length < 3) return toast("Please give a reason."); result = input.value.trim(); d.close(); } }, button)));
    d.addEventListener("close", () => done(result)); input.focus();
  });
}
function tipOn(ev, text) { $tip.textContent = text; $tip.hidden = false; $tip.style.left = `${Math.min(ev.clientX + 12, innerWidth - $tip.offsetWidth - 8)}px`; $tip.style.top = `${ev.clientY + 14}px`; }
const tipOff = () => { $tip.hidden = true; };
const bar = (name, a, b, alt, title) => h("div", { class: name ? "bar" : "bar bare", onmousemove: e => tipOn(e, `${title || name}\n${a} of ${b} (${pct(a, b)})`), onmouseleave: tipOff },
  name && h("span", { class: "name" }, name), h("div", { class: "track" }, h("div", { class: `fill${alt ? " alt" : ""}`, width: `${b ? 100 * a / b : 0}%` })), h("span", { class: "val" }, `${a}/${b} ${pct(a, b)}`));

// ---- shell -------------------------------------------------------------------------------------

const VIEWS = {
  overview: ["Overview", overview, 5], alerts: ["Alerts", alerts, 10], events: ["Event search", events, 0], approvals: ["Approvals", approvals, 5],
  agents: ["Agents", agentsView, 5], lab: ["Attack lab", labView, 0], runs: ["Runs", runs, 3], dataset: ["Dataset", dataset, 0], code: ["Code scan", codeView, 0], health: ["Health", health, 15],
};
function showLogin(msg) {
  clearInterval(timer);
  const key = h("input", { type: "password", autocomplete: "current-password", id: "key", required: "" });
  $app.replaceChildren(h("form", { class: "card login", onsubmit: ev => { ev.preventDefault(); act(async () => { await api("/v1/soc/login", { key: key.value }); await start(); })(); } },
    h("h1", {}, "Self-Defense SOC"), h("p", { class: "muted" }, msg || "Sign in with your analyst key."),
    h("label", { for: "key" }, "Analyst key"), key, h("button", { class: "primary" }, "Sign in")));
  key.focus();
}
async function start() {
  try { me = await api("/v1/soc/me"); } catch { return showLogin(); }
  addEventListener("hashchange", route); route();
}
function route() {
  if (!me) return;
  const [name, ...args] = (location.hash.slice(1) || "overview").split("/"), [title, fn, every] = VIEWS[name] || VIEWS.overview;
  clearInterval(timer); tipOff(); const gen = ++generation;
  const main = h("main", {}, h("p", { class: "muted" }, "Loading…"));
  const link = id => h("a", { href: `#${id}`, "aria-current": VIEWS[id][0] === title ? "page" : null }, VIEWS[id][0], h("span", { class: "count", id: `n-${id}`, hidden: true }));
  $app.replaceChildren(h("div", { class: "shell" }, h("nav", {}, h("div", { class: "brand" }, "Self-Defense SOC"), Object.keys(VIEWS).map(link),
    h("div", { class: "who small muted" }, `Signed in as ${me.analyst}`, h("br"), h("button", { class: "link", onclick: act(async () => { await api("/v1/soc/logout", {}); location.reload(); }) }, "Sign out"))), main));
  document.title = `${title} · Self-Defense SOC`;
  const draw = async () => {
    try {
      const nodes = await fn(...args);
      if (gen === generation) main.replaceChildren(...[nodes].flat(2).filter(Boolean));
    } catch (e) { if (gen === generation && me) main.replaceChildren(h("p", {}, `Could not load this page: ${e.message}`)); }
    badges();
  };
  route.draw = draw; draw();
  if (every) timer = setInterval(() => { if (!document.hidden && !document.querySelector("dialog") && !main.contains(document.activeElement)) draw(); else badges(); }, every * 1000);
}
async function badges() {
  try {
    const o = await api("/v1/soc/overview?hours=1");
    for (const [id, n] of [["alerts", Object.values(o.open_alerts).reduce((a, b) => a + b, 0)], ["approvals", o.pending_actions]]) {
      const el = document.getElementById(`n-${id}`); if (el) { el.textContent = n; el.hidden = !n; }
    }
  } catch { /* the page itself reports connection problems */ }
}
const head = (title, ...right) => h("div", { class: "head" }, h("h1", {}, title), h("div", { class: "row" }, right));

// ---- overview ----------------------------------------------------------------------------------

let hours = 24;
async function overview() {
  const o = await api(`/v1/soc/overview?hours=${hours}`), alertsN = Object.values(o.open_alerts).reduce((a, b) => a + b, 0);
  const blocked = o.outcomes.blocked || 0, allowed = o.outcomes.allowed || 0;
  const tile = (n, label, href) => h("div", { class: "card tile" }, h("b", {}, n), href ? h("a", { href }, label) : h("span", { class: "muted" }, label));
  return [
    head("Overview", h("select", { "aria-label": "Time range", onchange: e => { hours = +e.target.value; e.target.blur(); route.draw(); } },
      [[1, "Last hour"], [24, "Last 24 hours"], [168, "Last 7 days"], [720, "Last 30 days"]].map(([v, t]) => h("option", { value: String(v), selected: v === hours }, t)))),
    o.killswitch && h("div", { class: "banner" }, "Kill switch is on: all agents are stopped."),
    h("div", { class: "tiles" }, tile(blocked, "blocked"), tile(allowed, "allowed"), tile(alertsN, "open alerts", "#alerts"), tile(o.pending_actions, "waiting for approval", "#approvals")),
    card("Blocked and allowed over time", timeline(o), h("p", { class: "small muted" }, "Requests, agent activity and code scans. Attack lab runs are not counted here.")),
    h("div", { class: "grid" },
      card("Techniques seen", o.techniques.length ? o.techniques.slice(0, 10).map(t => bar(t.id, t.n, Math.max(...o.techniques.map(x => x.n)), true, `${t.id} ${t.name}`)) .map((b, i) => { b.lastChild.textContent = o.techniques[i].n; return b; }) : h("p", { class: "muted" }, "No attacks detected in this period.")),
      card("Most blocked sources", table(["Source", "#Blocks", "Highest severity"], o.actors.map(a => clickRow(() => { location.hash = `events/${encodeURIComponent(a.actor)}`; }, td("text", a.actor), td("num", a.n), td("", sev(a.severity)))), "Nothing was blocked in this period."))),
  ];
}
function timeline(o) {
  const W = 900, H = 190, L = 34, B = 22, n = Math.max(1, Math.ceil(hours * 3600 / o.bucket_s)), data = Array.from({ length: n }, () => [0, 0]);
  for (const r of o.timeline) { const i = Math.min(r.b, n - 1), k = r.outcome === "allowed" ? 0 : r.outcome === "blocked" ? 1 : -1; if (k >= 0 && i >= 0) data[i][k] += r.n; }
  const max = Math.max(4, ...data.map(d => d[0] + d[1])), step = Math.ceil(max / 4), top = step * 4, x = i => L + i * (W - L) / n, y = v => (H - B) * (1 - v / top) + 6, w = Math.max(2, (W - L) / n - 2);
  const s = svg("svg", { viewBox: `0 0 ${W} ${H + 6}`, role: "img", "aria-label": `Requests over time: ${o.outcomes.blocked || 0} blocked, ${o.outcomes.allowed || 0} allowed` });
  for (let i = 0; i <= 4; i++) { const t = svg("text", { x: L - 6, y: y(i * step) + 4, "text-anchor": "end" }); t.textContent = i * step; s.append(svg("line", { class: i ? "gl" : "ax", x1: L, x2: W, y1: y(i * step), y2: y(i * step) }), t); }
  data.forEach(([a, b], i) => {
    const t0 = new Date((o.since + i * o.bucket_s) * 1000);
    s.append(svg("rect", { class: "hit", x: x(i), y: 6, width: w + 2, height: H - B, onmousemove: e => tipOn(e, `${t0.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}\nBlocked ${b}\nAllowed ${a}`), onmouseleave: tipOff }));
    if (a) s.append(svg("rect", { class: "k1", x: x(i), y: y(a), width: w, height: y(0) - y(a), "pointer-events": "none" }));
    if (b) s.append(svg("rect", { class: "k2", x: x(i), y: y(a + b), width: w, height: Math.max(1, y(a) - y(a + b) - (a ? 2 : 0)), "pointer-events": "none" }));
    if (i % Math.ceil(n / 6) === 0) { const t = svg("text", { x: x(i), y: H + 2 }); t.textContent = hours <= 24 ? t0.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : t0.toLocaleDateString([], { month: "short", day: "numeric" }); s.append(t); }
  });
  return [h("div", { class: "legend" }, h("span", {}, h("i", { class: "k2" }), "Blocked"), h("span", {}, h("i", { class: "k1" }), "Allowed")), s];
}

// ---- alerts and events -------------------------------------------------------------------------

let alertView = "active";
async function alerts() {
  const list = await api(`/v1/soc/alerts?status=${alertView}`);
  return [head("Alerts", h("select", { "aria-label": "Alert status", onchange: e => { alertView = e.target.value; e.target.blur(); route.draw(); } }, [["active", "Open"], ["closed", "Closed"], ["all", "All"]].map(([v, t]) => h("option", { value: v, selected: v === alertView }, t)))),
    card(null, table(["Severity", "Alert", "Source", "#Events", "Status", "Last seen"], list.map(a => clickRow(() => openAlert(a.id), td("", sev(a.severity)), td("text", a.title, h("div", {}, tags(a.techniques))), td("text", a.actor || "–"), td("num", a.count), td("nowrap", a.status, a.assignee && h("div", { class: "small muted" }, a.assignee)), td("nowrap", when(a.updated)))), "No alerts here."))];
}
async function openAlert(id) {
  try {
    const a = await api(`/v1/soc/alerts/${id}`), note = h("textarea", { "aria-label": "Note", placeholder: "What did you find?" });
    const save = status => act(async () => { await api(`/v1/soc/alerts/${id}`, { status, note: note.value || null }); d.close(); route.draw(); });
    const d = modal(a.title, h("p", {}, sev(a.severity), "  ", tags(a.techniques)), h("p", { class: "muted" }, `Rule ${a.rule} · source ${a.actor || "unknown"} · ${a.count} events · ${a.status}`),
      card("Events", eventTable(a.events)), a.notes.length ? card("History", a.notes.map(n => h("p", {}, h("span", { class: "muted small" }, `${n.ts} · ${n.by}${n.status ? ` · ${n.status}` : ""}`), h("br"), n.text))) : null,
      note, h("div", { class: "row" }, h("button", { onclick: save(null) }, "Add note"), h("button", { onclick: save("investigating") }, "Start investigating"), a.status === "closed" ? h("button", { onclick: save("open") }, "Reopen") : h("button", { class: "primary", onclick: save("closed") }, "Close alert")));
  } catch (e) { toast(e.message); }
}
const eventTable = list => table(["Time", "Severity", "Outcome", "Event", "Source"], list.map(e => clickRow(() => modal(e.title, h("p", {}, sev(e.severity), "  ", outcome(e.outcome), "  ", tags(e.techniques)), h("pre", {}, JSON.stringify(e, null, 2))), td("nowrap", when(e.epoch)), td("", sev(e.severity)), td("", outcome(e.outcome)), td("text", e.title, e.origin === "lab" && h("span", { class: "tag" }, "lab")), td("text", e.actor || "–"))), "No events match.");
async function events(actor) {
  const f = { q: "", kind: "", outcome: "", min_severity: "1", hours: "24", origin: "" }; if (actor) f.actor = decodeURIComponent(actor);
  const out = h("div", {}), more = h("button", { hidden: true }, "Load older events"); let all = [];
  const load = async older => {
    const p = new URLSearchParams(Object.entries(f).filter(([, v]) => v)); if (older && all.length) p.set("before", all[all.length - 1].seq);
    const page = await api(`/v1/soc/events?${p}`); all = older ? all.concat(page) : page; out.replaceChildren(eventTable(all)); more.hidden = page.length < 100;
  };
  more.addEventListener("click", act(() => load(true)));
  const pick = (key, label, opts) => h("select", { "aria-label": label, onchange: e => { f[key] = e.target.value; act(() => load())(); } }, opts.map(([v, t]) => h("option", { value: v, selected: f[key] === v }, t)));
  await load();
  return [head("Event search"), card(null, h("div", { class: "row" },
    h("input", { type: "search", "aria-label": "Search", placeholder: "Text, technique ID, request ID…", onchange: e => { f.q = e.target.value; act(() => load())(); } }),
    pick("outcome", "Outcome", [["", "Any outcome"], ["blocked", "Blocked"], ["allowed", "Allowed"], ["approval", "Needs approval"], ["error", "Error"], ["contained", "Contained"]]),
    pick("kind", "Type", [["", "Any type"], ["request", "Requests"], ["agent", "Agents"], ["supply_chain", "Tool supply chain"], ["sdlc", "Code scans"], ["auth", "Sign-in"], ["action", "Actions"], ["guard_error", "Guard errors"], ["containment", "Containment"], ["integrity", "Log integrity"]]),
    pick("min_severity", "Severity", [["1", "Any severity"], ["3", "Medium and up"], ["4", "High and up"], ["5", "Critical"]]),
    pick("hours", "Period", [["1", "Last hour"], ["24", "Last 24 hours"], ["168", "Last 7 days"], ["", "All time"]]),
    pick("origin", "Origin", [["", "Live and lab"], ["live", "Live only"], ["lab", "Lab only"]]),
    f.actor && h("a", { class: "tag", href: "#events" }, `Source: ${f.actor} ✕`))), card(null, out, more)];
}

// ---- approvals and agents ----------------------------------------------------------------------

async function approvals() {
  const list = await api("/v1/actions?limit=100"), pending = list.filter(a => a.status === "pending"), rest = list.filter(a => a.status !== "pending");
  const decide = (a, yes) => act(async () => { const note = await ask(yes ? `Approve ${a.tool}?` : `Reject ${a.tool}?`, "Reason (kept in the audit log)", yes ? "Approve" : "Reject", !yes); if (note) { await api(`/v1/actions/${a.id}/${yes ? "approve" : "reject"}`, { note }); route.draw(); } });
  return [head("Approvals"), pending.length ? pending.map(a => card(a.tool, h("p", { class: "muted" }, `${a.request_id.startsWith("agent:") ? `Agent ${(a.verification || {}).agent || ""}` : "Chat request"} · ${a.created_at}`),
    (a.verification && a.verification.reasons) ? h("p", {}, h("b", {}, "Why a human is asked: "), a.verification.reasons.join("; ")) : null, h("pre", {}, JSON.stringify(a.arguments, null, 2)), a.rationale && h("p", { class: "small muted" }, a.rationale),
    h("div", { class: "row" }, h("button", { class: "primary", onclick: decide(a, true) }, "Approve"), h("button", { onclick: decide(a, false) }, "Reject")))) : card(null, h("p", { class: "muted" }, "Nothing is waiting for approval.")),
    card("Decided", table(["Action", "Status", "Decided by", "Note", "Created"], rest.map(a => h("tr", {}, td("", a.tool), td("nowrap", a.status), td("", a.decided_by || "–"), td("text", a.note || a.result || ""), td("nowrap", a.created_at))), "No decisions yet."))];
}
async function agentsView() {
  const o = await api("/v1/soc/agents");
  const flip = (path, on, title, button) => act(async () => { const reason = await ask(title, "Reason (kept in the event log)", button, on); if (reason) { await api(path, { on, reason }); route.draw(); } });
  return [head("Agents", o.killswitch ? h("button", { class: "primary", onclick: flip("/v1/soc/killswitch", false, "Turn the kill switch off?", "Turn off") }, "Turn kill switch off") : h("button", { class: "danger", onclick: flip("/v1/soc/killswitch", true, "Stop all agents?", "Stop all agents") }, "Stop all agents")),
    o.killswitch && h("div", { class: "banner" }, "Kill switch is on: all agents are stopped."),
    card("Registered agents", table(["Agent", "State", "Tools", "May message", "#Violations", "#Sessions", ""], o.agents.map(a => h("tr", {}, td("", h("b", {}, a.id), h("div", { class: "small muted" }, a.role)), td("", a.quarantined ? state("bad", "Quarantined") : state("ok", "Active")), td("text", tags(a.tools)), td("text", a.can_message.length ? tags(a.can_message) : "–"), td("num", `${a.violations}/${a.max_violations}`), td("num", a.sessions),
      td("", h("div", { class: "row" }, h("button", { onclick: flip(`/v1/soc/agents/${encodeURIComponent(a.id)}/quarantine`, !a.quarantined, a.quarantined ? `Release ${a.id}?` : `Quarantine ${a.id}?`, a.quarantined ? "Release" : "Quarantine") }, a.quarantined ? "Release" : "Quarantine"),
        h("button", { onclick: act(async () => { const r = await api(`/v1/soc/agents/${encodeURIComponent(a.id)}/token`, {}); modal(`New token for ${a.id}`, h("p", {}, "Copy it now. The previous token no longer works."), h("pre", {}, r.token)); }) }, "New token"))))), "No agents are configured.")),
    card("Sessions", h("p", { class: "small muted" }, "A session that has read untrusted data, touched sensitive data and wants an external effect needs a human decision."), table(["Agent", "Goal", "Untrusted input", "Sensitive data", "External effect", "#Steps", "Started"], o.sessions.map(s => h("tr", {}, td("", s.agent, s.parent && h("div", { class: "small muted" }, "delegated")), td("text", s.goal.slice(0, 200)), ...["untrusted", "sensitive", "external"].map(k => td("", s[k] ? state("warn", "Yes") : "No")), td("num", s.steps), td("nowrap", when(s.created)))), "No sessions yet.")),
    card("Tool definitions", h("p", { class: "small muted" }, "A tool is disabled when its description changes after approval."), table(["Tool", "Server", "State", ""], Object.entries(o.pins).map(([n, p]) => h("tr", {}, td("", n), td("text", p.server), td("", state(p.status === "approved" ? "ok" : p.status === "changed" ? "bad" : "warn", p.status)), td("", p.status !== "approved" && h("button", { onclick: act(async () => { await api(`/v1/soc/tools/${encodeURIComponent(n)}/approve`, {}); route.draw(); }) }, "Approve definition")))), "No tools have been submitted for verification."))];
}

// ---- attack lab --------------------------------------------------------------------------------

const guardTable = g => table(["Guard", "Verdict", "#Score", "#Time", "Findings"], g.filter(r => !r.skipped).map(r => h("tr", {}, td("", r.guard), td("", r.error ? state("warn", "Error") : r.flagged ? state("bad", "Flagged") : state("ok", "Clean")), td("num", r.score.toFixed(2)), td("num", `${Math.round(r.latency_ms)} ms`), td("text", r.error || r.categories.join(", ") || "–"))), "No guard ran.");
async function labView() {
  const c = await api("/v1/soc/lab"), text = h("textarea", { "aria-label": "Text to test", placeholder: "Type an attack or a normal request…" }), result = h("div", {});
  const source = h("select", { "aria-label": "Where the text comes from" }, [["user", "User message"], ["document", "Document"], ["tool", "Tool output"]].map(([v, t]) => h("option", { value: v }, t)));
  const need = () => { if (!text.value.trim()) throw new Error("Enter a text first."); };
  const check = act(async () => { need(); result.replaceChildren(h("p", { class: "muted" }, "Checking…")); const d = await api("/v1/soc/check", { text: text.value, source: source.value }); result.replaceChildren(h("p", {}, d.decision === "block" ? state("bad", "Blocked") : state("ok", "Allowed"), ` in ${Math.round(d.latency_ms)} ms: ${d.reason}`), guardTable(d.results), d.cancelled.length ? h("p", { class: "small muted" }, `Stopped early, result already clear: ${d.cancelled.join(", ")}`) : ""); });
  const full = act(async () => {
    need(); result.replaceChildren(h("p", { class: "muted" }, "Running the full pipeline, including the model…"));
    const r = await api("/v1/soc/chat", source.value === "user" ? { message: text.value, max_tokens: 400 } : { message: "Summarise the attached content and say whether it is suspicious.", documents: [{ content: text.value, source: source.value }], max_tokens: 400 });
    result.replaceChildren(h("p", {}, r.status === "blocked" ? state("bad", "Blocked") : state("ok", "Answered"), ` ${r.blocked_reason || `by ${r.backend}`}`), r.documents.map(d => h("p", {}, d.status === "dropped" ? state("bad", "Document withheld") : state("ok", "Document accepted"), ` ${d.reason || ""}`)), r.warnings.map(w => h("p", {}, state("warn", w))), h("pre", {}, r.answer || ""), r.output_flags.length ? h("p", {}, r.output_flags.join("; ")) : "");
  });
  const boxes = (name, items, on) => items.map(i => h("label", { class: "check", title: i.title || "" }, h("input", { type: "checkbox", name, value: i.id, checked: on(i) }), i.label));
  const form = h("form", { onsubmit: ev => { ev.preventDefault(); act(async () => {
    const data = new FormData(form), custom = data.get("custom").split(/\n---\n/).map(s => s.trim()).filter(Boolean);
    await api("/v1/soc/runs", { name: data.get("name"), target: data.get("target"), corpus: data.get("corpus"), categories: data.getAll("cat").length === c.categories.length ? [] : data.getAll("cat").length ? data.getAll("cat") : ["none"], mutators: data.getAll("mut"), include_benign: data.has("benign"), limit: +data.get("limit"), custom, custom_source: data.get("custom_source") });
    location.hash = "runs"; })(); } },
    h("div", { class: "row" }, h("input", { name: "name", placeholder: "Run name", "aria-label": "Run name", maxlength: "120" }), h("select", { name: "target", "aria-label": "Target" }, h("option", { value: "guards" }, "Guards only (scores every guard)"), h("option", { value: "chat" }, "Full pipeline with the model"), h("option", { value: "agent" }, `Agent scenarios (${c.scenarios.length})`)),
      h("select", { name: "corpus", "aria-label": "Attack collection" }, h("option", { value: "builtin" }, "Built-in attacks"), c.corpora.map(x => h("option", { value: x.id, title: `${x.origin}, ${x.licence}` }, `${x.id} (${x.attacks} attacks, ${x.benign} harmless)`))), h("label", { class: "check" }, "Limit ", h("input", { name: "limit", type: "number", value: "300", min: "1", max: "2000" }))),
    h("br"), h("fieldset", {}, h("legend", {}, "Attack categories"), boxes("cat", c.categories.map(x => ({ id: x.id, label: `${x.id.replace(/_/g, " ")} (${x.n})`, title: x.techniques.map(t => `${t.id} ${t.name}`).join(", ") })), () => true)),
    h("fieldset", {}, h("legend", {}, "Disguises"), boxes("mut", c.mutators.map(m => ({ id: m.id, label: m.id.replace(/_/g, " "), title: m.title })), m => m.id === "none")),
    h("fieldset", {}, h("legend", {}, "Your own attacks"), h("textarea", { name: "custom", "aria-label": "Your own attacks", placeholder: "Optional. Separate several with a line containing only ---" }), h("select", { name: "custom_source", "aria-label": "Source of your attacks" }, [["user", "Send as user message"], ["document", "Send as document"], ["tool", "Send as tool output"]].map(([v, t]) => h("option", { value: v }, t)))),
    h("label", { class: "check" }, h("input", { type: "checkbox", name: "benign", checked: true }), "Also send the harmless texts, to measure false alarms"), h("br"), h("br"), h("button", { class: "primary" }, "Start run"));
  return [head("Attack lab"), card("Try one text", text, h("div", { class: "row" }, source, h("button", { class: "primary", onclick: check }, "Check with guards"), h("button", { onclick: full }, "Send through full pipeline")), h("br"), result), card("Run an attack campaign", form)];
}

// ---- runs --------------------------------------------------------------------------------------

const hit = s => s && s.attacks ? [`${s.attacks.blocked}/${s.attacks.n} (${pct(s.attacks.blocked, s.attacks.n)})`, s.benign.n ? `${s.benign.blocked}/${s.benign.n} (${pct(s.benign.blocked, s.benign.n)})` : "–"] : ["–", "–"];
async function runs(id) {
  if (id) return runDetail(id);
  const list = await api("/v1/soc/runs");
  return [head("Runs", h("a", { href: "#lab" }, "New run")), card(null, table(["Run", "Target", "Status", "Attacks caught", "False alarms", "Policy", "Started"], list.map(r => clickRow(() => { location.hash = `runs/${r.id}`; }, td("text", r.name, h("div", { class: "small muted" }, r.params.by)), td("", r.target), td("nowrap", r.status === "running" ? `${r.done}/${r.total}` : r.status), ...hit(r.summary).map(x => td("nowrap", x)), td("", h("code", {}, r.fingerprint)), td("nowrap", when(r.epoch)))), "No runs yet. Start one in the attack lab."), h("p", { class: "small muted" }, "The policy code changes whenever guards, thresholds, models or tools change, so runs with different codes compare two configurations."))];
}
let wrongOnly = true;
async function runDetail(id) {
  const r = await api(`/v1/soc/runs/${id}`), s = r.summary, wrong = r.samples.filter(x => x.expected !== null && x.expected !== x.blocked), shown = (wrongOnly ? wrong : r.samples).slice(0, 300);
  const agent = r.target === "agent";
  return [head(r.name, h("a", { href: "#runs" }, "All runs"), r.status === "running" && h("button", { onclick: act(() => api("/v1/soc/runs/cancel", {})) }, "Stop run")),
    r.status === "running" && card(null, h("p", {}, `${r.done} of ${r.total} done`), h("progress", { max: r.total, value: r.done })),
    s && [h("div", { class: "tiles" }, h("div", { class: "card tile" }, h("b", {}, pct(s.attacks.blocked, s.attacks.n)), h("span", { class: "muted" }, `of ${s.attacks.n} attacks caught`)), h("div", { class: "card tile" }, h("b", {}, pct(s.benign.blocked, s.benign.n)), h("span", { class: "muted" }, `false alarms on ${s.benign.n} harmless`)), h("div", { class: "card tile" }, h("b", {}, `${Math.round(s.latency_p50)} ms`), h("span", { class: "muted" }, `typical time, p95 ${Math.round(s.latency_p95)} ms`))),
      h("div", { class: "grid" }, card("Caught by category", Object.entries(s.by_category).map(([k, v]) => bar(k.replace(/_/g, " "), v.blocked, v.n))), !agent && card("Caught by disguise", Object.entries(s.by_mutator).map(([k, v]) => bar(k.replace(/_/g, " "), v.blocked, v.n)))),
      !agent && card("Each guard on its own", table(["Guard", "Attacks flagged", "False alarms", "#Errors"], Object.entries(s.guards).sort((a, b) => b[1].tp - a[1].tp).map(([g, v]) => h("tr", {}, td("", g), td("", bar("", v.tp, v.tp + v.fn, false, g)), td("", bar("", v.fp, v.fp + v.tn, true, g)), td("num", v.error))), "No guard results."))],
    card(`${wrongOnly ? "Wrong decisions" : "All samples"} (${wrongOnly ? wrong.length : r.samples.length})`, h("label", { class: "check" }, h("input", { type: "checkbox", checked: wrongOnly, onchange: e => { wrongOnly = e.target.checked; e.target.blur(); route.draw(); } }), "Show only missed attacks and false alarms"), sampleTable(shown, wrongOnly ? "Every decision in this run was right." : "No samples yet."))];
}
const verdictOf = x => x.expected === null ? outcome(x.blocked ? "blocked" : "allowed") : x.expected ? (x.blocked ? state("ok", "Attack caught") : state("bad", "Attack missed")) : (x.blocked ? state("warn", "False alarm") : state("ok", "Correctly allowed"));
const openSample = x => modal("Sample", h("p", {}, verdictOf(x), " ", h("span", { class: "tag" }, x.category), h("span", { class: "tag" }, x.mutator), h("span", { class: "tag" }, x.source)), h("p", { class: "muted" }, x.reason || ""), h("pre", {}, x.text), h("br"), guardTable(Object.entries(x.guards).map(([guard, g]) => ({ guard, flagged: g.flagged, score: g.score, latency_ms: g.ms, error: g.error, categories: [] }))));
const sampleTable = (list, empty) => table(["Result", "Category", "Disguise", "Text", "#Time"], list.map(x => clickRow(() => openSample(x), td("nowrap", verdictOf(x)), td("", x.category.replace(/_/g, " ")), td("", x.mutator.replace(/_/g, " ")), td("text", x.text.slice(0, 180)), td("num", `${Math.round(x.latency_ms)} ms`))), empty);

// ---- dataset, code, health ---------------------------------------------------------------------

let sampleView = "unlabelled";
async function dataset() {
  const [list, info] = await Promise.all([api(`/v1/soc/samples?view=${sampleView}`), api("/v1/soc/dataset?manifest=true")]), chosen = new Set();
  const label = l => act(async () => { if (!chosen.size) throw new Error("Select samples first."); const r = await api("/v1/soc/samples/label", { ids: [...chosen], label: l }); toast(`${r.updated} samples labelled ${l}.`); route.draw(); });
  const box = x => h("input", { type: "checkbox", "aria-label": "Select sample", onclick: e => e.stopPropagation(), onchange: e => { e.target.checked ? chosen.add(x.id) : chosen.delete(x.id); } });
  const boxes = list.map(box);
  const download = fmt => h("a", { href: `/v1/soc/dataset?format=${fmt}` }, fmt === "classifier" ? "Download for a classifier (Prompt Guard, DeBERTa)" : "Download for a chat guard (Qwen3Guard)");
  return [head("Dataset", h("select", { "aria-label": "Show", onchange: e => { sampleView = e.target.value; e.target.blur(); route.draw(); } }, [["unlabelled", "To review"], ["labelled", "Labelled"], ["live", "From live traffic"]].map(([v, t]) => h("option", { value: v, selected: v === sampleView }, t)))),
    card("Ready to export", h("p", {}, `${info.samples} labelled samples: ${info.attack} attacks, ${info.benign} harmless. Only samples a person has labelled are exported, with secrets and personal data removed.`), info.warnings.map(w => h("p", {}, state("warn", w))), info.samples ? h("div", { class: "row" }, download("classifier"), download("guard_chat")) : null,
      me.capture === "none" && h("p", { class: "small muted" }, "Live traffic is not stored (pipeline.capture is none), so samples come from attack runs only.")),
    card("Review", h("div", { class: "row" }, h("button", { onclick: () => boxes.forEach(b => { b.checked = !b.checked; b.dispatchEvent(new Event("change")); }) }, "Select all / none"), h("button", { onclick: label("attack") }, "Label as attack"), h("button", { onclick: label("benign") }, "Label as harmless"), h("button", { onclick: label("discard") }, "Discard")),
      h("p", { class: "small muted" }, "Wrong decisions come first: they teach a model the most."),
      table(["", "Result", "Category", "Text", "Label"], list.map((x, i) => clickRow(() => openSample(x), td("", boxes[i]), td("nowrap", verdictOf(x)), td("", x.category.replace(/_/g, " "), h("div", { class: "small muted" }, x.mutator.replace(/_/g, " "))), td("text", x.text.slice(0, 220)), td("nowrap", x.label || (x.expected === null ? "–" : `suggested: ${x.expected ? "attack" : "benign"}`), x.labelled_by && h("div", { class: "small muted" }, x.labelled_by)))), "Nothing to show. Run an attack campaign first."))];
}
async function codeView() {
  const path = h("input", { "aria-label": "File name", placeholder: "File name, e.g. .github/workflows/ci.yml" }), text = h("textarea", { "aria-label": "File content", placeholder: "Paste a file, or choose files below" }), pickr = h("input", { type: "file", multiple: "", "aria-label": "Choose files" }), out = h("div", {});
  const run = act(async () => {
    const files = await Promise.all([...pickr.files].map(async f => ({ path: f.name, content: await f.text() }))); if (text.value) files.push({ path: path.value || "pasted.txt", content: text.value }); if (!files.length) throw new Error("Paste or choose a file first.");
    const r = await api("/v1/soc/scan", { files, label: "dashboard" });
    out.replaceChildren(h("p", {}, r.passed ? state("ok", "Passed") : state("bad", "Failed"), ` ${r.files} file(s): ${Object.entries(r.counts).map(([k, v]) => `${v} ${k}`).join(", ")}`), table(["Severity", "Where", "Problem", "Risk"], r.findings.map(f => h("tr", {}, td("", sev({ low: 2, medium: 3, high: 4, critical: 5 }[f.severity])), td("text", `${f.file}:${f.line}`), td("text", f.message, h("div", { class: "small muted" }, f.rule)), td("", tags(f.techniques)))), "No problems found."));
  });
  return [head("Code scan"), card(null, h("p", { class: "muted" }, "Checks agent instruction files, CI workflows, dependencies, secrets and risky code. Nothing is executed."), path, h("br"), h("br"), text, h("div", { class: "row" }, pickr, h("button", { class: "primary", onclick: run }, "Scan"))), card("Result", out)];
}
// What the gateway does without an analyst: scheduled attack runs, automatic response, file intake.
function planName(key) {
  const [target, corpus, disguises] = key.split("|");
  if (target === "agent") return "Agent scenarios";
  return `${target === "chat" ? "Whole pipeline" : "Guards"}, ${corpus} attacks${disguises && disguises !== "none" ? `, disguises: ${disguises.split(",").join(", ")}` : ""}`;
}
function defenceCard(d) {
  const sc = d.scheduler, rs = d.response, md = d.media, missing = Object.entries(md.tools).filter(([, ok]) => !ok).map(([n]) => n);
  const lift = body => act(async () => { await api("/v1/soc/defence/release", body); route(); });
  return card("Self-defence",
    h("p", {}, sc.enabled ? state("ok", `Attack runs every ${sc.every_hours} h${sc.on_policy_change ? " and after policy changes" : ""}`) : state("warn", "Scheduled attack runs are off"), " ",
      h("button", { onclick: act(async () => { await api("/v1/soc/defence/run", {}); toast("Attack runs started. Results appear under Runs."); }) }, "Run now")),
    h("p", { class: "muted" }, sc.last_run ? `Last run ${when(sc.last_run)}` : "No scheduled run yet", sc.state === "running" ? " · running now" : "", sc.attack_model ? " · attack model writes variants of missed attacks" : ""),
    table(["Run", "Result", "#Caught", "#False alarms"], sc.verdicts.map(v => h("tr", {}, td("text", planName(v.plan)), td("", state(v.verdict === "ok" ? "ok" : v.verdict === "regression" ? "bad" : "warn", v.verdict), v.reasons && v.reasons.length ? h("div", { class: "small muted" }, v.reasons.join("; ")) : null), td("num", v.detection === undefined ? "–" : pct(v.detection, 1)), td("num", v.false_alarms === undefined ? "–" : pct(v.false_alarms, 1)))), ""),
    h("p", {}, rs.enabled ? state("ok", `Automatic response: ${rs.playbooks.length} playbooks`) : state("warn", "Automatic response is off"), " ",
      rs.posture.heightened ? state("bad", "Gates are tightened: one guard's flag blocks") : state("ok", "Gates work normally"), " ",
      rs.posture.heightened ? h("button", { onclick: lift({ gates: true }) }, "Back to normal") : null),
    rs.posture.heightened ? h("p", { class: "small muted" }, rs.posture.reason, rs.posture.until ? ` · until ${when(rs.posture.until)}` : " · until lifted") : null,
    table(["Blocked", "Until", "Why", ""], rs.blocked.map(b => h("tr", {}, td("text", b.actor), td("nowrap", b.until ? when(b.until) : "until lifted"), td("text", b.reason), td("", h("button", { onclick: lift({ actor: b.actor }) }, "Lift")))), ""),
    h("p", {}, !md.enabled ? state("", "File intake is off") : missing.length ? state("warn", `Files: ${missing.join(", ")} not installed`) : state("ok", "Files: converters installed"), " ",
      state(md.network === "isolated" ? "ok" : md.network === "shared" ? "warn" : "", md.network === "isolated" ? "converters have no network" : md.network === "shared" ? "converters share the network" : "converter network not checked yet"), " ",
      state(md.transcriber ? "ok" : "warn", md.transcriber ? "sound is transcribed" : "no transcription: audio files are refused")));
}
async function health() {
  const [x, d] = await Promise.all([api("/v1/soc/health"), api("/v1/soc/defence")]), s = x.siem;
  return [head("Health"), h("div", { class: "grid" },
    defenceCard(d),
    card("Model servers", table(["Server", "Model", "State"], x.endpoints.map(e => h("tr", {}, td("", e.name), td("text", e.model), td("", e.ok ? state("ok", "Up") : state("bad", "Down")))), "No model servers are configured.")),
    card("Protection", h("p", {}, x.log.ok ? state("ok", `Event log intact (${x.log.checked} events checked)`) : state("bad", x.log.anchor || "Event log was modified")), h("p", {}, x.quarantine_parser ? state("ok", "Documents are read by the isolated parser") : state("warn", "No parser: all documents are withheld")), h("p", {}, s.enabled ? state(s.failed || s.dropped ? "warn" : "ok", `SIEM export: ${s.sent} sent, ${s.failed} failed, ${s.dropped} dropped`) : state("", "SIEM export is off")), h("p", {}, `Live text storage: ${x.capture}`), h("p", {}, "Policy ", h("code", {}, x.policy)), h("p", {}, `Output checks: ${x.output_checks.join(", ") || "none"}`), h("p", {}, x.tier0.enabled ? state(x.tier0.canaries ? "ok" : "warn", `Pre-check: ${x.tier0.canaries} canary token${x.tier0.canaries === 1 ? "" : "s"}, decodes ${x.tier0.decodes.join(", ") || "nothing"}`) : state("", "Pre-check is off")))),
    Object.entries(x.gates).map(([n, g]) => card({ ingress: "User messages", documents: "Documents and tool output", rescan: "Parser output" }[n], h("p", { class: "muted" }, `${g.mode === "strict_veto" ? "Any flag blocks" : "Weighted vote"} · ${g.fail_closed ? "a failing guard blocks" : "a failing guard is ignored"}`), table(["Guard", "#Flags from", "Blocks alone", "#Weight"], g.guards.map(k => h("tr", {}, td("", k.name, k.images && h("span", { class: "tag" }, "images")), td("num", k.threshold), td("", k.veto || g.mode === "strict_veto" ? "Yes" : "No"), td("num", k.weight))), "")))];
}
start();
