/* Authz Broker Console.
 *
 * A static, dependency-free client for the broker's own HTTP API, served by the broker at /console under
 * a strict CSP (no inline script or style, no other host). The API token, idle sign-out, sending a
 * request and HTML escaping come from the shared console kit (kit.js, loaded first): the token lives in
 * one variable in the kit's closure, never in localStorage, sessionStorage or a cookie, so reloading the
 * page signs you out and there is no ambient credential for a cross-site request to ride on. Paths here
 * are the node's own; behind a front door the kit puts them under the page's base path (the node fills
 * it in, AAB_CONSOLE_BASE_PATH) and may send the front door's own cookie (AAB_CONSOLE_CREDENTIALS), which
 * the node never reads. Every string from the server is escaped before it is put into HTML.
 */
(() => {
"use strict";

/* ---------- API paths (every endpoint this console calls) ---------- */
const P = {
  health: "/health",
  consoleSignin: "/v1/console/signin",
  consoleSignout: "/v1/console/signout",
  policy: "/v1/policy",
  stats: "/v1/stats",
  spend: "/v1/spend",
  freezes: "/v1/freezes",
  peps: "/v1/peps",
  tokens: "/v1/tokens",
  tokensReload: "/v1/tokens/reload",
  tokenRevoke: "/v1/tokens/{name}/revoke",
  release: "/v1/instances/release",
  ledgerExport: "/v1/ledger/export",
  ledgerVerify: "/v1/ledger/verify",
  proposeApply: "/v1/policy/propose/apply",
  propose: "/v1/policy/propose",
  reload: "/v1/policy/reload",
  agents: "/v1/agents",
  feed: "/v1/feed",
  replay: "/v1/replay",
  record: "/v1/records/{id}",
  freeze: "/v1/freeze",
  unfreeze: "/v1/unfreeze",
  escalations: "/v1/escalations",
  approve: "/v1/escalations/{id}/approve",
  reject: "/v1/escalations/{id}/reject",
  decisionVerify: "/v1/decisions/verify",
  quarantine: "/v1/federation/quarantine",
  discover: "/v1/federation/discover"
};
const fillPath = (tpl, params) => tpl.replace(/\{(\w+)\}/g, (_, k) => encodeURIComponent(params[k]));

/* ---------- vocabulary from the engine (src/aab/engine.py) ---------- */
const AXES = ["capability", "classification", "reach", "time", "spend"];
const REASON_KEYS = {
  "within grant": "allow", "capability not granted": "capability", "classification exceeds ceiling": "classification",
  "out of time window": "time", "reach denied": "reach", "delegation intersection denied": "delegation", "budget exceeded": "spend",
  "escalated for human approval": "escalate", "frozen": "frozen", "identity not verified": "identity",
  "identity not bound to agent class": "binding", "delegation chain invalid": "chain", "approved by human": "approved",
  "approval not valid for this request": "approval", "reputation below threshold": "reputation",
  "request does not match the signed intent": "intent", "message replayed": "replay", "observe mode": "observe"
};
const HARD = new Set(["identity", "binding", "frozen", "chain", "intent", "replay", "approval"]);
const HARD_ORDER = ["identity", "binding", "frozen", "chain", "intent", "replay", "approval"];
const GRANT_ORDER = ["capability", "classification", "reach", "time", "spend", "delegation", "reputation", "provenance"];

/* ---------- session (memory only) ---------- */
const KIT = window.BulletproofConsoleKit;
const SESSION = KIT.createSession({ onIdle: idleSignOut });
let ME = null;

const CAPS = {
  operator: ["feed", "policy", "stats", "freeze", "reload", "propose", "apply", "enroll", "discover", "verify", "export", "esc-view", "tokens", "peps", "quarantine", "release", "revoke", "tokens-reload"],
  auditor: ["feed", "policy", "stats", "verify", "export", "peps", "quarantine", "tokens"],
  approver: ["approve", "esc-view"]
};
const NEED = {
  freeze: "operator", reload: "operator", propose: "operator", apply: "operator", enroll: "operator", discover: "operator",
  tokens: "operator or auditor", approve: "approver", verify: "operator or auditor", export: "operator or auditor", feed: "operator or auditor",
  release: "operator", revoke: "operator", "tokens-reload": "operator"
};
// The server's step-up rule (aab/server.py check_step_up): the reason is 8 to 500 characters after trimming.
const STEP_UP_MIN = 8, STEP_UP_MAX = 500;
const can = (cap) => !!ME && ME.roles.some((r) => (CAPS[r] || []).includes(cap));
const gate = (cap) => (can(cap) ? "" : `disabled title="Needs the ${NEED[cap] || cap} role"`);

const VIEWS = [
  ["overview", "Overview", "stats"], ["decisions", "Live decisions", "feed"], ["approvals", "Approvals", "esc-view"],
  ["agents", "Agents & grants", "policy"], ["policy", "Policy", "policy"], ["ledger", "Evidence ledger", "verify"],
  ["federation", "Federation", "quarantine"], ["access", "Access & enforcement points", "peps"]
];
const allowedViews = () => VIEWS.filter((v) => can(v[2]));

function freshState() {
  return {
    view: null, showApi: false, live: true, filters: { outcome: "all", surface: "all", cls: "all" },
    selectedClass: null, replay: null, replayRecords: null, proposals: {}, applyPending: null,
    health: null, policy: null, stats: null, spend: null, freezes: null, quarantine: null, peps: null, tokens: null,
    esc: null, escDone: null, verify: null, verifying: false, decisionCheck: null,
    feed: [], afterSeq: 0, feedLoaded: false, freshSeq: null,
    err: {}, offlineSince: null
  };
}
let S = freshState();
let timers = [];

/* ---------- helpers ---------- */
const esc = KIT.esc;
const short = (s, a = 14, b = 5) => { s = String(s ?? ""); return s.length > a + b + 1 ? s.slice(0, a) + "…" + s.slice(-b) : s; };
const fmt = (n) => (typeof n === "number" ? n.toLocaleString("en-US") : esc(n ?? "—"));
const CHIP_CLASSES = new Set(["allow", "deny", "escalate", "observe", "enforce", "frozen", "control", "plain"]);
const chip = (cls, text) => `<span class="chip ${CHIP_CLASSES.has(cls) ? cls : "plain"}">${esc(text)}</span>`;
const api = (s) => `<span class="api">${esc(s)}</span>`;
const pct = (n, d) => (d > 0 ? Math.max(0, Math.min(100, (n / d) * 100)) : 0);
const $ = (id) => document.getElementById(id);
function utc(iso, len = 8) {
  const d = new Date(iso);
  return isNaN(d) ? esc(iso || "—") : d.toISOString().slice(11, 11 + len);
}
function utcFull(iso) {
  const d = new Date(iso);
  return isNaN(d) ? esc(iso || "—") : d.toISOString().slice(0, 19).replace("T", " ") + " UTC";
}
const reasonKey = (r) => REASON_KEYS[r] || null;
const isHard = (d) => d.kind === "decision" && d.decision === "deny" && HARD.has(reasonKey(d.reason));
// A caller whose claim did not hold (its identity proof did not verify, or the verified
// identity is not bound to the class it named) is never shown as the agent it named: it is
// filed under unverified:<name>, as aab/attribution.py does for replay, stats and the CLI.
const UNVERIFIED = "unverified:";
const BINDING_REASON = "identity not bound to agent class";
// The binding denials in which the identity was never tied to the class it named; a bound
// identity denied only for its version is who it says it is.
const UNBOUND_DETAILS = ["agent class is not enrolled in policy", "verified identity is not bound to this agent class", "agent card attests a different agent class"];
// A bound identity naming an instance another identity owns: the class is its own, the instance is not.
const INSTANCE_OWNED_DETAIL = "agent_instance is bound to another identity";
const unverifiedLabel = (n) => (n == null ? n : String(n).startsWith(UNVERIFIED) ? String(n) : UNVERIFIED + n);
function attributable(d) {
  if ((d.kind || "decision") !== "decision") return true;
  const id = (d.principal || {}).identity;
  if (id && id.verified === false) return false;
  return !(d.reason === BINDING_REASON && UNBOUND_DETAILS.includes(d.detail));
}
// True unless the record's agent_instance claim did not hold (an instance-owned denial included).
const instanceAttributable = (d) => attributable(d) && !((d.kind || "decision") === "decision" && d.reason === BINDING_REASON && d.detail === INSTANCE_OWNED_DETAIL);
const principal = (d) => {
  const p = d.principal || {};
  if (!attributable(d)) return { ...p, agent_class: unverifiedLabel(p.agent_class), agent_instance: unverifiedLabel(p.agent_instance), verified: false };
  if (!instanceAttributable(d)) return { ...p, agent_instance: unverifiedLabel(p.agent_instance) };
  return p;
};
function outcomeChip(d) {
  if (d.kind === "control") return chip("control", (d.action || {}).capability || "control");
  if (d.kind === "observation") return chip("control", "observation");
  if (d.decision === "allow" && d.would_be && d.would_be !== "allow") return chip("observe", "allow · would " + d.would_be);
  return chip(d.decision || "control", d.decision || "record");
}
function detailText(detail) {
  if (detail == null) return "";
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) return detail.map((e) => (e && e.msg ? `${(e.loc || []).slice(1).join(".")}: ${e.msg}` : JSON.stringify(e))).join("; ");
  return JSON.stringify(detail);
}
function toast(msg, bad) {
  const t = document.createElement("div");
  t.className = "toast" + (bad ? " bad" : "");
  t.textContent = msg;
  $("toasts").appendChild(t);
  setTimeout(() => t.remove(), 5200);
}

/* ---------- HTTP ---------- */
class ApiError extends Error {
  constructor(kind, status, message, cli) { super(message); this.kind = kind; this.status = status; this.cli = cli || null; }
}
async function call(method, path, opts = {}) {
  let res;
  try {
    res = await KIT.send(method, path, { token: SESSION.token(), query: opts.query, body: opts.body, accept: opts.raw ? "*/*" : "application/json" });
  } catch (_e) {
    setOffline(true);
    throw new ApiError("network", 0, "Cannot reach the broker.");
  }
  setOffline(false);
  if (res.status === 401) {
    if (!opts.signingIn) signOut("The broker no longer accepts your token. Sign in again.");
    throw new ApiError("auth", 401, "The broker did not accept this token.");
  }
  if (!res.ok) {
    let data = {};
    try { data = await res.json(); } catch (_e) { /* not JSON */ }
    const msg = detailText(data.detail) || `The broker answered ${res.status}.`;
    if (res.status === 403 && msg.startsWith("cross-site request refused")) {
      throw new ApiError("cross-site", 403, "The broker refused this page's request as cross-site. If the console is behind a proxy, set AAB_CONSOLE_ORIGINS to this page's origin.");
    }
    throw new ApiError(res.status === 403 ? "forbidden" : "http", res.status, msg, data.cli);
  }
  return opts.raw ? res : res.json();
}
function setOffline(on) {
  const el = $("offline");
  if (!el) return;
  if (on) {
    if (!S.offlineSince) S.offlineSince = new Date();
    el.textContent = `Cannot reach the broker. Showing data from before ${S.offlineSince.toISOString().slice(11, 19)} UTC. Retrying.`;
    el.hidden = false;
  } else if (S.offlineSince) {
    S.offlineSince = null;
    el.hidden = true;
  }
}
async function load(key, fn) {
  try {
    S[key] = await fn();
    S.err[key] = null;
  } catch (e) {
    if (e.kind === "auth") throw e;
    if (e.kind !== "network") S.err[key] = e;
  }
}
function errorNotice(key, what) {
  const e = S.err[key];
  if (!e) return "";
  const msg = e.kind === "forbidden" ? `Your token's role cannot read ${what}.` : `Could not load ${what}: ${e.message}`;
  return `<div class="notice bad">${esc(msg)}</div>`;
}
const loadingOr = (key, what) => errorNotice(key, what) || `<div class="loading">Loading ${esc(what)}…</div>`;

/* ---------- loaders ---------- */
const L = {
  health: () => load("health", () => call("GET", P.health)),
  policy: () => load("policy", () => call("GET", P.policy)),
  stats: () => load("stats", () => call("GET", P.stats, { query: { hours: 24 } })),
  spend: () => load("spend", () => call("GET", P.spend)),
  freezes: () => load("freezes", () => call("GET", P.freezes)),
  quarantine: () => load("quarantine", async () => (await call("GET", P.quarantine)).items || []),
  peps: () => load("peps", async () => (await call("GET", P.peps)).peps || []),
  tokens: () => load("tokens", async () => (await call("GET", P.tokens)).tokens || []),
  esc: () => load("esc", async () => (await call("GET", P.escalations, { query: { status: "pending" } })).escalations || []),
  escDone: () => load("escDone", async () => {
    const lists = await Promise.all(["approved", "rejected", "used"].map((s) => call("GET", P.escalations, { query: { status: s } })));
    return lists.flatMap((l) => l.escalations || []).sort((a, b) => String(b.decided_at || b.created_at).localeCompare(String(a.decided_at || a.created_at))).slice(0, 10);
  })
};
function loadersFor(view) {
  const want = { health: true };
  const add = (...ks) => ks.forEach((k) => { want[k] = true; });
  if (view === "overview") { add("stats", "policy", "spend", "freezes"); if (can("esc-view")) add("esc"); if (can("quarantine")) add("quarantine"); }
  if (view === "decisions") add("policy", "freezes");
  if (view === "approvals") add("esc", "escDone");
  if (view === "agents") add("policy", "spend", "freezes");
  if (view === "policy") add("policy");
  if (view === "federation") add("policy", "quarantine");
  if (view === "access") { add("peps"); if (can("tokens")) add("tokens"); }
  return Object.keys(want).map((k) => L[k]);
}
async function refreshView(quiet) {
  const view = S.view;
  try {
    await Promise.all(loadersFor(view).map((f) => f()));
  } catch (e) {
    if (e.kind === "auth") return;
  }
  if (view !== S.view || !ME) return;
  if (quiet && hasDraft()) { renderChrome(); return; }
  render();
}
function hasDraft() {
  if ($("overlay").firstChild) return true;
  const v = $("view");
  return [...v.querySelectorAll("textarea, input[type=text]")].some((el) => el.value.trim() !== "" || el === document.activeElement);
}

/* ---------- feed ---------- */
let feedBusy = false;
async function loadFeedInitial() {
  if (!can("feed")) return;
  const head = S.health && S.health.ledger ? S.health.ledger.seq : 0;
  const after = Math.max(0, head - 400);
  try {
    const r = await call("GET", P.feed, { query: { after_seq: after, limit: 500 } });
    S.feed = (r.records || []).slice().reverse();
    S.afterSeq = r.next_after_seq || after;
    S.feedLoaded = true;
  } catch (e) {
    if (e.kind !== "network" && e.kind !== "auth") S.err.feed = e;
  }
}
async function pollFeed() {
  if (!ME || !can("feed") || !S.live || feedBusy || !S.feedLoaded) return;
  feedBusy = true;
  try {
    const r = await call("GET", P.feed, { query: { after_seq: S.afterSeq, limit: 500 } });
    const recs = r.records || [];
    if (recs.length) {
      S.afterSeq = r.next_after_seq;
      S.feed = recs.slice().reverse().concat(S.feed).slice(0, 2000);
      S.freshSeq = recs[recs.length - 1].seq;
      if (S.health && S.health.ledger) S.health.ledger.seq = S.afterSeq;
      reactToRecords(recs);
      if (S.view === "decisions") { const b = $("feed-body"); if (b) b.innerHTML = feedRows(filtered()); }
      renderNodebar();
    }
  } catch (_e) { /* offline banner or sign-out already handled */ }
  feedBusy = false;
}
function reactToRecords(recs) {
  const caps = new Set(recs.map((r) => (r.action || {}).capability));
  const tasks = [];
  if (caps.has("aab.policy.activate") && can("policy")) tasks.push(L.policy(), L.health());
  if ((caps.has("aab.freeze") || caps.has("aab.unfreeze")) && can("policy")) tasks.push(L.freezes());
  if ((recs.some((r) => r.decision === "escalate") || [...caps].some((c) => String(c).startsWith("aab.escalation"))) && can("esc-view")) tasks.push(L.esc());
  if (tasks.length) Promise.all(tasks).then(() => { renderNav(); if (!hasDraft() && S.view !== "decisions") render(); }).catch(() => {});
}

/* ---------- chrome ---------- */
function renderNav() {
  const pending = S.esc ? S.esc.length : 0;
  $("nav").innerHTML = allowedViews().map(([id, label]) =>
    `<a href="#${id}" ${S.view === id ? 'aria-current="page"' : ""}>${esc(label)}${id === "approvals" && pending ? `<span class="count">${pending}</span>` : ""}</a>`).join("");
  const h = S.health || {};
  $("rail-foot").innerHTML = `<div>${ME.admin_writes ? "Policy changes from the console are on." : "Policy changes run on the node. Console writes are off."}</div><div>bulletproof-authz-broker ${esc(h.version ? "v" + h.version : "")}</div>`;
}
function chainChip() {
  const v = S.verify;
  if (S.verifying) return chip("plain", "checking chain…");
  if (!v) return chip("plain", "chain not checked yet");
  return v.ok ? chip("allow", "chain verified " + v.at) : chip("deny", "chain broken at seq " + v.first_bad_seq);
}
function renderNodebar() {
  const h = S.health || {};
  const seq = h.ledger ? h.ledger.seq : null;
  const version = h.policy_version || (S.policy && S.policy.policy_version) || "—";
  $("nodebar").innerHTML = `
    <span class="fact"><span class="k">Node</span> <span class="mono" title="${esc(ME.node_id)}">${esc(short(ME.node_id, 16, 6))}</span></span>
    <span class="fact"><span class="k">Policy</span> <span class="mono">${esc(version)}</span></span>
    <span class="fact"><span class="k">Ledger</span> <span class="mono num">seq ${fmt(seq)}</span> ${chainChip()}</span>
    <span class="spacer"></span>
    <label class="toggle" for="api-toggle"><input type="checkbox" id="api-toggle" ${S.showApi ? "checked" : ""}> Show API map</label>
    <span class="fact"><span class="k">Signed in as</span> <b>${esc(ME.name)}</b> ${ME.roles.map((r) => `<span class="tag">${esc(r)}</span>`).join(" ")}</span>
    <button class="btn" type="button" id="signout-btn">Sign out</button>`;
}
function renderChrome() { renderNav(); renderNodebar(); }
function render() {
  if (!ME) return;
  document.body.classList.toggle("show-api", S.showApi);
  renderChrome();
  $("view").innerHTML = (RENDER[S.view] || viewOverview)();
  post();
}
function post() {
  document.querySelectorAll("[data-w]").forEach((el) => { el.style.width = Math.max(0, Math.min(100, Number(el.dataset.w) || 0)).toFixed(2) + "%"; });
  document.querySelectorAll("[data-left]").forEach((el) => { el.style.left = Math.max(0, Math.min(100, Number(el.dataset.left) || 0)).toFixed(2) + "%"; });
  tickCountdowns();
}
function tickCountdowns() {
  const now = Date.now();
  document.querySelectorAll(".countdown[data-exp]").forEach((el) => {
    const left = Date.parse(el.dataset.exp) - now;
    if (isNaN(left)) { el.textContent = "unknown"; return; }
    if (left <= 0) { el.textContent = "expired"; el.classList.add("low"); return; }
    const m = Math.floor(left / 60000), s = Math.floor(left / 1000) % 60;
    el.textContent = `${m} min ${String(s).padStart(2, "0")} s`;
    el.classList.toggle("low", left < 15 * 60000);
  });
}

/* ---------- overview ---------- */
function stackedChart(buckets) {
  const W = 760, H = 330, Lm = 40, Rm = 8, T = 10, Bm = 26;
  const n = buckets.length || 1;
  const max = Math.max(1, ...buckets.map((x) => (x.allow || 0) + (x.deny || 0) + (x.escalate || 0)));
  const step = niceStep(max / 4);
  const top = step * Math.ceil(max / step);
  const y = (v) => T + (H - T - Bm) * (1 - v / top);
  const bw = (W - Lm - Rm) / n;
  let s = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Decisions per hour">`;
  for (let v = 0; v <= top + 1e-9; v += step) s += `<line class="grid" x1="${Lm}" x2="${W - Rm}" y1="${y(v).toFixed(1)}" y2="${y(v).toFixed(1)}"/><text x="${Lm - 6}" y="${(y(v) + 3).toFixed(1)}" text-anchor="end">${fmt(v)}</text>`;
  const every = Math.max(1, Math.round(n / 8));
  buckets.forEach((x, i) => {
    const x0 = Lm + i * bw + Math.min(2, bw * 0.1), w = Math.max(1, bw - Math.min(4, bw * 0.2));
    let base = 0;
    [["allow", "b-allow", "allowed"], ["deny", "b-deny", "denied"], ["escalate", "b-escalate", "escalated"]].forEach(([k, cls, label]) => {
      const v = x[k] || 0;
      if (!v) return;
      s += `<rect class="${cls}" x="${x0.toFixed(1)}" y="${y(base + v).toFixed(1)}" width="${w.toFixed(1)}" height="${(y(base) - y(base + v)).toFixed(1)}"><title>${esc(utc(x.hour, 5))} UTC · ${label} ${v}</title></rect>`;
      base += v;
    });
    if (i % every === 0 || i === n - 1) s += `<text x="${(x0 + w / 2).toFixed(1)}" y="${H - 8}" text-anchor="middle">${esc(utc(x.hour, 2))}</text>`;
  });
  return s + "</svg>";
}
function niceStep(raw) {
  if (raw <= 1) return 1;
  const mag = Math.pow(10, Math.floor(Math.log10(raw)));
  const r = raw / mag;
  return (r <= 1 ? 1 : r <= 2 ? 2 : r <= 2.5 ? 2.5 : r <= 5 ? 5 : 10) * mag;
}
function axisRows(keys, counts, max, cls) {
  return keys.map((k) => `<div class="axis-row"><span>${esc(k)}</span><span class="bar"><i class="${cls(k)}" data-w="${pct(counts[k] || 0, max)}"></i></span><span class="n num">${fmt(counts[k] || 0)}</span></div>`).join("");
}
function classMode(name, a) {
  const frozen = S.freezes && (S.freezes.classes || []).some((f) => f.agent_class === name);
  return frozen ? chip("frozen", "frozen") : chip(a.mode === "observe" ? "observe" : "enforce", a.mode || "enforce");
}
function spendRows(name) { return (S.spend && S.spend.classes && S.spend.classes[name]) || []; }
function spendText(name) {
  const rows = spendRows(name).filter((r) => r.limit != null);
  if (!rows.length) return '<span class="muted">no budget</span>';
  return rows.map((r) => `${esc(r.period === "month" ? r.spent_month : r.spent_day)} / ${esc(r.limit)} ${esc(r.currency)}`).join("<br>");
}
function viewOverview() {
  const st = S.stats;
  if (!st) return head("Overview", "What your agents did in the last 24 hours, what was stopped, and what is waiting on a person.") + loadingOr("stats", "the decision statistics");
  const t = st.totals || {};
  const all = (t.allow || 0) + (t.deny || 0) + (t.escalate || 0);
  const by = st.deny_by || {};
  const grantKeys = GRANT_ORDER.filter((k) => AXES.includes(k) || by[k]).concat(Object.keys(by).filter((k) => !GRANT_ORDER.includes(k) && !HARD.has(k)));
  const hardKeys = HARD_ORDER.filter((k) => by[k] || k === "identity" || k === "binding");
  const soft = grantKeys.reduce((n, k) => n + (by[k] || 0), 0);
  const hard = hardKeys.reduce((n, k) => n + (by[k] || 0), 0);
  const maxBy = Math.max(1, ...Object.values(by));
  const allowPct = all ? (t.allow / all) * 100 : 0;
  const agents = (S.policy && S.policy.agents) || {};
  const observe = Object.keys(agents).filter((k) => agents[k].mode === "observe");
  const pending = S.esc || [];
  const oldest = pending.slice().sort((a, b) => String(a.expires_at).localeCompare(String(b.expires_at)))[0];
  const quarantine = S.quarantine || [];

  const approvalsCard = can("esc-view")
    ? `<div class="attn escalate"><span class="eyebrow">Waiting on a person</span><span class="big num">${pending.length}</span>
        <p>${oldest ? `The oldest expires in <span class="countdown" data-exp="${esc(oldest.expires_at)}"></span>. An expired request stays denied.` : "No requests are waiting."}</p>
        <button class="link" type="button" data-go="approvals">Review approvals</button></div>`
    : `<div class="attn escalate"><span class="eyebrow">Escalated today</span><span class="big num">${fmt(t.escalate || 0)}</span><p>Approval requests are decided by people with the approver role.</p></div>`;
  const observeCard = `<div class="attn observe"><span class="eyebrow">In observe mode</span><span class="big">${observe.length ? esc(observe.length === 1 ? observe[0] : observe.length + " classes") : "None"}</span>
      <p>${observe.length ? `${fmt(t.would_deny || 0)} requests in the last 24 hours were allowed only because of observe mode. Review the proposed grant, then enforce.` : "Every agent class is enforced."}</p>
      ${observe.length ? `<button class="link" type="button" data-go="agents" data-class="${esc(observe[0])}">Review ${esc(observe[0])}</button>` : ""}</div>`;
  const unknownCard = `<div class="attn deny"><span class="eyebrow">Unknown callers</span><span class="big num">${fmt((by.identity || 0) + (by.binding || 0))}</span>
      <p>Hard denials: ${fmt(by.identity || 0)} proofs failed and ${fmt(by.binding || 0)} identities are not enrolled. Observe mode never admits these.</p>
      <button class="link" type="button" data-go="decisions" data-outcome="hard">See the requests</button></div>`;
  const fedCard = can("quarantine")
    ? `<div class="attn"><span class="eyebrow">Federation</span><span class="big num">${fmt(quarantine.length)}</span><p>Items discovery refused and quarantined.</p><button class="link" type="button" data-go="federation">Open quarantine</button></div>`
    : "";

  return `${head("Overview", "What your agents did in the last 24 hours, what was stopped, and what is waiting on a person.", `<span class="muted sm">Since ${esc(utcFull(st.since))}</span>`)}
  <section class="attention" aria-label="Needs attention">${approvalsCard}${observeCard}${unknownCard}${fedCard}</section>
  ${errorNotice("policy", "the policy")}
  <section class="kpis" aria-label="Last 24 hours">
    <div class="kpi"><span class="eyebrow">Decisions</span><span class="v">${fmt(all)}</span><span class="s">across A2A, web and email</span></div>
    <div class="kpi"><span class="eyebrow">Allowed</span><span class="v">${allowPct.toFixed(1)}%</span><div class="meter"><i data-w="${allowPct}"></i></div></div>
    <div class="kpi"><span class="eyebrow">Denied</span><span class="v deny">${fmt(t.deny || 0)}</span><span class="s">${fmt(soft)} by grant · ${fmt(hard)} hard</span></div>
    <div class="kpi"><span class="eyebrow">Escalated</span><span class="v escalate">${fmt(t.escalate || 0)}</span><span class="s">${can("esc-view") ? `${fmt(pending.length)} waiting now` : "sent to a person"}</span></div>
    <div class="kpi"><span class="eyebrow">Observe: would deny</span><span class="v observe">${fmt(t.would_deny || 0)}</span><span class="s">allowed while observed</span></div>
  </section>
  <div class="grid-3">
    <section class="panel"><header><h2>Decisions per hour</h2><div class="legend"><span><i class="allow"></i>allowed</span><span><i class="deny"></i>denied</span><span><i class="escalate"></i>escalated</span></div></header>
      <div class="body chart">${stackedChart(st.buckets || [])}</div></section>
    <section class="panel"><header><h2>Why requests were denied</h2>${api("GET /v1/stats")}</header>
      <div class="body axes">
        <div class="split">Grant axes · ${fmt(soft)}</div>
        ${axisRows(grantKeys, by, maxBy, () => "")}
        <div class="split">Hard denials · ${fmt(hard)}</div>
        ${axisRows(hardKeys, by, maxBy, (k) => (k === "frozen" ? "frozen" : "hard"))}
      </div></section>
  </div>
  <section class="panel"><header><h2>Agent classes</h2>${api("GET /v1/policy")}</header>
    <div class="body table-wrap">${Object.keys(agents).length ? `<table>
      <thead><tr><th>Class</th><th>Mode</th><th>Ceiling</th><th>Spend today</th><th>Last 24 h</th><th></th></tr></thead>
      <tbody>${Object.entries(agents).map(([k, a]) => {
        const c = (st.by_class || {})[k] || {};
        return `<tr class="clickable" data-go="agents" data-class="${esc(k)}" tabindex="0">
        <td><b>${esc(k)}</b><span class="sub">${esc(a.description || "")}</span></td>
        <td>${classMode(k, a)}</td><td>${esc((a.grant || {}).ceiling || "—")}</td>
        <td class="num">${spendText(k)}</td>
        <td class="num">${fmt(c.allow || 0)} allowed · ${fmt(c.deny || 0)} denied${c.escalate ? ` · ${fmt(c.escalate)} escalated` : ""}</td>
        <td class="right"><span class="link">Open</span></td></tr>`; }).join("")}</tbody></table>` : `<div class="empty">No agent classes are enrolled. Enroll one from Agents & grants.</div>`}</div></section>`;
}
function head(title, text, extra) {
  return `<div class="view-head"><div><h1>${esc(title)}</h1><p>${esc(text)}</p></div>${extra ? `<div class="row">${extra}</div>` : ""}</div>`;
}

/* ---------- live decisions ---------- */
function glyph(d) {
  if (d.kind !== "decision") return "";
  if (isHard(d)) return `<span class="glyph" title="Stopped before the grant check">${AXES.map(() => '<i class="skip"></i>').join("")}</span>`;
  const idx = d.failed_axis ? AXES.indexOf(d.failed_axis) : -1;
  const esc_ = d.decision === "escalate" || (d.would_be && d.would_be !== "allow");
  return `<span class="glyph" title="${esc(d.failed_axis ? d.failed_axis + " axis" : "all five axes passed")}">${AXES.map((_, i) =>
    `<i class="${i === idx ? (esc_ ? "esc" : "fail") : idx >= 0 && i > idx ? "skip" : ""}"></i>`).join("")}</span>`;
}
function filtered() {
  const f = S.filters;
  return S.feed.filter((d) => {
    if (f.outcome === "control") return d.kind === "control";
    if (d.kind !== "decision") return false;
    const okOutcome = f.outcome === "all" ? true : f.outcome === "hard" ? isHard(d) : f.outcome === "observe" ? !!(d.would_be && d.would_be !== "allow") : d.decision === f.outcome;
    return okOutcome && (f.surface === "all" || d.surface === f.surface) && (f.cls === "all" || principal(d).agent_class === f.cls);
  });
}
function rowText(d) {
  if (d.kind === "control") return d.reason || (d.detail && d.detail.reason) || (d.human_actor ? "by " + d.human_actor : "");
  if (d.decision === "allow" && !(d.would_be && d.would_be !== "allow")) return d.reason;
  return d.detail || d.reason;
}
function feedRows(list) {
  if (!S.feedLoaded) return `<tr><td colspan="6">${loadingOr("feed", "the decision feed")}</td></tr>`;
  if (!list.length) return `<tr><td colspan="6" class="muted">No records match these filters yet. New decisions appear here as they are recorded.</td></tr>`;
  return list.slice(0, 150).map((d) => {
    const p = principal(d);
    const act = d.action || {};
    return `<tr class="clickable${d.seq === S.freshSeq ? " fresh" : ""}" data-decision="${esc(d.seq)}" tabindex="0">
    <td class="mono num">${utc(d.ts)}<span class="sub">seq ${fmt(d.seq)}</span></td>
    <td>${outcomeChip(d)}</td>
    <td><b>${esc(p.agent_class || (d.kind === "control" ? d.human_actor || "—" : "—"))}</b><span class="sub mono">${esc(p.agent_instance || "")}</span></td>
    <td><span class="mono">${esc(act.capability || "")}${act.verb ? ":" + esc(act.verb) : ""}</span><span class="sub mono">${esc(short((d.resource || {}).id || "", 34, 8))}</span></td>
    <td>${glyph(d)}<span class="reason">${esc(rowText(d))}</span></td>
    <td>${d.surface ? `<span class="tag">${esc(d.surface)}</span>` : ""}</td></tr>`;
  }).join("");
}
function viewDecisions() {
  const f = S.filters;
  const opt = (v, l, cur) => `<option value="${esc(v)}" ${cur === v ? "selected" : ""}>${esc(l)}</option>`;
  const classes = new Set(Object.keys((S.policy && S.policy.agents) || {}));
  S.feed.forEach((d) => { if (principal(d).agent_class) classes.add(principal(d).agent_class); });
  return `${head("Live decisions", "Every request an enforcement point sent to this node, as it is signed into the ledger. Open one to see which gate decided it.", api("GET /v1/feed?after_seq="))}
  ${errorNotice("feed", "the decision feed")}
  <section class="panel ${S.live ? "" : "paused"}">
    <div class="feed-bar">
      <div class="filters">
        <select id="f-outcome" aria-label="Outcome">${opt("all", "All decisions", f.outcome)}${opt("allow", "Allowed", f.outcome)}${opt("deny", "Denied", f.outcome)}${opt("escalate", "Escalated", f.outcome)}${opt("hard", "Hard denials", f.outcome)}${opt("observe", "Observe: would deny", f.outcome)}${opt("control", "Administrative actions", f.outcome)}</select>
        <select id="f-surface" aria-label="Surface">${opt("all", "All surfaces", f.surface)}${opt("a2a", "A2A", f.surface)}${opt("web", "Web", f.surface)}${opt("email", "Email", f.surface)}</select>
        <select id="f-cls" aria-label="Agent class">${opt("all", "All classes", f.cls)}${[...classes].sort().map((k) => opt(k, k, f.cls)).join("")}</select>
      </div>
      <div class="row"><span class="live-dot" aria-hidden="true"></span><span class="sm">${S.live ? "Live, every 2 s" : "Paused"}</span>
        <button class="btn" id="live-btn" type="button">${S.live ? "Pause" : "Resume"}</button></div>
    </div>
    <div class="table-wrap"><table>
      <thead><tr><th>Time (UTC)</th><th>Outcome</th><th>Agent</th><th>Action</th><th title="capability · classification · reach · time · spend">Grant axes</th><th>Surface</th></tr></thead>
      <tbody id="feed-body">${feedRows(filtered())}</tbody></table></div>
    <p class="hint m0 empty">Showing the latest ${fmt(Math.min(150, filtered().length))} of ${fmt(S.feed.length)} records loaded in this session.</p>
  </section>`;
}
const STAGES = [
  ["authenticate", "Authenticate", "Proof of the agent's identity verified"],
  ["bind", "Bind", "Identity enrolled for this class; not frozen"],
  ["intent", "Signed intent", "Email only: request equals the signed intent, spent once"],
  ["chain", "Delegation chain", "Each link a recorded, fresh allow to the next hop"],
  ["authorize", "Authorize", "Own grant and every ancestor's, on five axes"],
  ["approval", "Approval", "A human approval for this exact request, used once"],
  ["mode", "Mode", "Observe turns a soft deny into allow and records would-be"],
  ["record", "Record", "Appended to the hash-chained ledger"],
  ["respond", "Sign and respond", "Signed with the node key; the enforcement point verifies before acting"]
];
function failStage(d) {
  const k = reasonKey(d.reason);
  if (k === "identity") return "authenticate";
  if (k === "binding") return "bind";
  if (k === "frozen") return d.failed_axis === "delegation" ? "chain" : "bind";
  if (k === "intent" || k === "replay") return "intent";
  if (k === "chain" || k === "reputation") return "chain";
  if (k === "approval") return "approval";
  if (d.failed_axis) return "authorize";
  return null;
}
function traceFor(d) {
  const order = STAGES.map((s) => s[0]);
  const failAt = failStage(d);
  const fi = failAt ? order.indexOf(failAt) : -1;
  const soft = d.would_be && d.would_be !== "allow";
  const hard = isHard(d);
  const chain = d.delegation_chain || [];
  return `<div class="trace">${STAGES.map(([k, label, sub], i) => {
    let cls = "", why = "", mark = "✓";
    if (k === "intent" && d.surface !== "email") { cls = "skip"; mark = "–"; sub = "Not an email request"; }
    else if (k === "intent" && !d.intent) { cls = "skip"; mark = "–"; sub = "No signed intent: not actionable mail"; }
    if (k === "chain" && !chain.length) { cls = "skip"; mark = "–"; sub = "No delegation: the agent acted for itself"; }
    if (k === "chain" && chain.length) sub = `${chain.length} link${chain.length > 1 ? "s" : ""}: ${chain.map((c) => short(c, 10, 4)).join(" → ")}`;
    if (k === "approval") {
      if (d.decision === "escalate") { cls = "esc"; mark = "!"; sub = "Waiting on a person"; why = d.escalation_id ? "escalation " + d.escalation_id : ""; }
      else if (reasonKey(d.reason) === "approved") { sub = "Approved by " + (d.human_actor || "a person") + "; used once"; }
      else if (failAt !== "approval") { cls = "skip"; mark = "–"; sub = "No approval needed"; }
    }
    if (fi >= 0 && i === fi) {
      if (d.decision === "escalate") { cls = "esc"; mark = "!"; why = d.detail || d.reason; }
      else { cls = "fail"; mark = "×"; why = (d.detail || d.reason) + (soft ? " (soft)" : ""); }
      if (d.failed_link != null) why += ` · chain link ${d.failed_link}`;
    } else if (fi >= 0 && i > fi && hard && k !== "record" && k !== "respond") { cls = "after"; mark = "·"; sub = "Not reached: a hard deny stops here"; why = ""; }
    if (k === "mode") {
      if (soft) { cls = "soft"; mark = "↺"; why = `observe: allowed, would be ${d.would_be}`; }
      else if (cls !== "after") sub = d.mode === "observe" ? "Observe mode; nothing to soften" : "Enforce mode";
    }
    if (k === "record") sub = `seq ${d.seq} · prev ${short(d.prev_hash || "", 15, 4)}`;
    if (k === "respond") sub = `Signed by ${d.signer || "the node key"} · policy ${d.policy_version || "—"}`;
    const axes = k === "authorize" && !hard && cls !== "skip" ? `<div class="axis-cells">${AXES.map((a, j) => {
      const ai = d.failed_axis ? AXES.indexOf(d.failed_axis) : -1;
      return `<span class="${j === ai ? (d.decision === "escalate" ? "esc" : "fail") : ai >= 0 && j > ai ? "after" : ""}">${a}</span>`;
    }).join("")}${d.failed_axis && !AXES.includes(d.failed_axis) ? `<span class="${d.decision === "escalate" ? "esc" : "fail"}">${esc(d.failed_axis)}</span>` : ""}</div>` : "";
    return `<div class="stage ${cls}"><span class="node" aria-hidden="true">${mark}</span><div class="what"><b>${esc(label)}</b><span>${esc(sub)}</span>${why ? `<span class="why">${esc(why)}</span>` : ""}${axes}</div></div>`;
  }).join("")}</div>`;
}
function jsonHtml(o) {
  return esc(JSON.stringify(o, null, 2))
    .replace(/&quot;([^&\n]+?)&quot;:/g, '<span class="k">"$1"</span>:')
    .replace(/: &quot;(.*?)&quot;(,?)$/gm, ': <span class="s">"$1"</span>$2');
}
function isFrozenInstance(inst) { return !!(S.freezes && (S.freezes.instances || []).some((f) => f.agent_instance === inst)); }
function isFrozenClass(cls) { return !!(S.freezes && (S.freezes.classes || []).some((f) => f.agent_class === cls)); }
function openRecord(d) {
  const p = principal(d);
  const act = d.action || {};
  const res = d.resource || {};
  const ctx = d.context || {};
  const ident = p.identity || {};
  const inst = p.agent_instance;
  const isDecision = d.kind === "decision";
  overlay(`<div class="scrim" data-close></div>
  <aside class="drawer" role="dialog" aria-modal="true" aria-label="Record ${esc(d.decision_id || d.seq)}">
    <header><div><div class="row">${outcomeChip(d)}<span class="mono muted small">${esc(d.decision_id || "")}</span></div>
      <h2 class="mt8">${esc(p.agent_class || d.human_actor || "node")} · <span class="mono">${esc(act.capability || "")}${act.verb ? ":" + esc(act.verb) : ""}</span></h2></div>
      <button class="close" type="button" data-close aria-label="Close">×</button></header>
    <div class="content">
      <dl class="kv">
        ${inst ? `<dt>Instance</dt><dd class="mono">${esc(inst)}</dd>` : ""}
        ${ident.subject ? `<dt>Identity</dt><dd class="mono" title="${esc(ident.subject)}">${esc(short(ident.subject, 24, 6))} <span class="muted">(${esc(ident.scheme || "")}${ident.verified ? ", verified" : ", not verified"})</span></dd>` : ""}
        ${res.id ? `<dt>Resource</dt><dd class="mono">${esc(res.id)}${res.classification ? ` <span class="muted">· ${esc(res.classification)}</span>` : ""}</dd>` : ""}
        ${ctx.reach ? `<dt>Reach</dt><dd class="mono">${esc(ctx.reach)}</dd>` : ""}
        ${ctx.amount ? `<dt>Amount</dt><dd class="num">${esc(ctx.amount)} ${esc(ctx.currency || "")}</dd>` : ""}
        ${ctx.derived_from ? `<dt>Derived from</dt><dd class="mono">${esc(typeof ctx.derived_from === "string" ? ctx.derived_from : JSON.stringify(ctx.derived_from))}${ctx.tainted ? " · tainted" : ""}</dd>` : ""}
        ${d.pep ? `<dt>Enforced by</dt><dd>${esc(d.pep)}${d.surface ? ` <span class="muted">· ${esc(d.surface)}</span>` : ""}</dd>` : ""}
        ${d.human_actor ? `<dt>Person</dt><dd>${esc(d.human_actor)}</dd>` : ""}
        ${d.reason && !isDecision ? `<dt>Reason</dt><dd>${esc(d.reason)}</dd>` : ""}
        <dt>Policy</dt><dd class="mono">${esc(d.policy_version || "—")}${d.mode ? ` <span class="muted">· ${esc(d.mode)}</span>` : ""}</dd>
        <dt>Recorded</dt><dd class="mono">${esc(utcFull(d.ts))} · seq ${fmt(d.seq)}</dd>
      </dl>
      ${isDecision ? `<section><div class="eyebrow mb10">How this was decided</div>${traceFor(d)}</section>` : ""}
      <section class="row">
        <button class="btn" type="button" data-verify-record="${esc(d.seq)}" ${gate("verify")}>Verify signature and chain</button>${api("GET /v1/ledger/verify")}
        ${inst && instanceAttributable(d) ? `<button class="btn bad" type="button" data-freeze-inst="${esc(inst)}" ${gate("freeze")}>${isFrozenInstance(inst) ? "Unfreeze" : "Freeze"} ${esc(inst)}</button>${api(isFrozenInstance(inst) ? "POST /v1/unfreeze" : "POST /v1/freeze")}` : ""}
        ${inst ? `<button class="btn" type="button" data-replay="${esc(inst)}" ${gate("feed")}>Replay this instance</button>${api("GET /v1/replay")}` : ""}
      </section>
      <div id="drawer-slot"></div>
      <section><div class="eyebrow mb8">Signed ledger record</div><pre class="json">${jsonHtml(d)}</pre></section>
    </div></aside>`);
}
async function verifyRecord(seq) {
  const slot = $("drawer-slot");
  slot.innerHTML = `<div class="inline-confirm"><span class="sm">Checking every record's signature and hash link up to the head…</span></div>`;
  try {
    const v = await call("GET", P.ledgerVerify);
    S.verify = Object.assign({}, v, { at: new Date().toISOString().slice(11, 16) + " UTC" });
    renderNodebar();
    if (!$("drawer-slot")) return;
    if (v.ok && v.count >= seq) {
      $("drawer-slot").innerHTML = `<div class="inline-confirm">${chip("allow", "signature and chain valid")}<span class="sm">Record ${fmt(seq)} is signed by this node's key and correctly linked. All ${fmt(v.count)} records checked.</span></div>`;
    } else if (!v.ok && v.first_bad_seq != null && v.first_bad_seq <= seq) {
      $("drawer-slot").innerHTML = `<div class="inline-confirm">${chip("deny", "chain broken")}<span class="sm">Verification failed at seq ${fmt(v.first_bad_seq)}: ${esc(v.reason)}. This record comes after the break, so it cannot be trusted.</span></div>`;
    } else {
      $("drawer-slot").innerHTML = `<div class="inline-confirm">${chip(v.ok ? "allow" : "escalate", v.ok ? "valid" : "break later in the chain")}<span class="sm">Record ${fmt(seq)} verified${v.ok ? "" : `; the chain breaks later, at seq ${fmt(v.first_bad_seq)}: ${esc(v.reason)}`}.</span></div>`;
    }
  } catch (e) {
    if ($("drawer-slot")) $("drawer-slot").innerHTML = `<div class="notice bad">${esc(e.message)}</div>`;
  }
}

/* ---------- approvals ---------- */
function sentence(s) {
  const p = s.principal || {};
  const a = s.action || {};
  const r = s.resource || {};
  const c = s.context || {};
  const who = p.agent_instance || p.agent_class || "an agent";
  return `<span class="mono">${esc(who)}</span> asks to <b>${esc(a.verb || "act on")}</b> <span class="mono">${esc(r.id || "a resource")}</span>${c.amount ? ` for <span class="num">${esc(c.amount)} ${esc(c.currency || "")}</span>` : ""}.`;
}
function escCard(e) {
  const s = e.summary || {};
  const p = s.principal || {};
  const a = s.action || {};
  const r = s.resource || {};
  const c = s.context || {};
  const chain = s.on_behalf_of || [];
  const pending = e.status === "pending";
  const id = esc(e.escalation_id);
  return `<article class="ask ${pending ? "" : "done"}">
    <div class="l">
      <div class="row">${pending ? chip("escalate", "waiting") : chip(e.status === "rejected" ? "deny" : "allow", e.status)}${s.surface ? `<span class="tag">${esc(s.surface)}</span>` : ""}<span class="mono muted small">${id}</span></div>
      <div class="sentence">${sentence(s)}</div>
      <div class="why-box"><b>${esc(s.why || "escalated for human approval")}</b>${s.failed_axis ? `<br><span class="muted">axis: ${esc(s.failed_axis)}</span>` : ""}</div>
      <dl class="kv">
        <dt>Agent</dt><dd>${esc(p.agent_class || "—")}${p.agent_instance ? ` <span class="mono muted">${esc(p.agent_instance)}</span>` : ""}</dd>
        <dt>Action</dt><dd class="mono">${esc(a.capability || "")}:${esc(a.verb || "")}</dd>
        ${r.classification ? `<dt>Classification</dt><dd>${esc(r.classification)}</dd>` : ""}
        ${c.reach ? `<dt>Reach</dt><dd class="mono">${esc(c.reach)}</dd>` : ""}
        ${chain.length ? `<dt>On behalf of</dt><dd class="mono">${chain.map((x) => esc(short(x, 12, 4))).join(" → ")}</dd>` : ""}
        ${c.derived_from ? `<dt>Derived from</dt><dd class="mono">${esc(typeof c.derived_from === "string" ? c.derived_from : JSON.stringify(c.derived_from))}${c.tainted ? " · untrusted content" : ""}</dd>` : ""}
        <dt>Requested</dt><dd class="mono">${esc(utcFull(e.created_at))}</dd>
      </dl>
      ${can("feed") ? `<button class="link sm" type="button" data-open-record="${esc(e.record_id)}">Open the decision record</button>` : ""}
    </div>
    <div class="r">
      ${pending ? `
        <div class="row between"><span class="eyebrow">Expires in</span><span class="countdown" data-exp="${esc(e.expires_at)}"></span></div>
        <div class="field"><label for="note-${id}">Note for the ledger</label>
          <textarea id="note-${id}" placeholder="Why you are approving or rejecting this" ${can("approve") ? "" : "disabled"}></textarea>
          <span class="hint">Recorded with your name. If you approve, the agent can retry this exact request once before the approval expires.</span>
          <span class="error" id="err-${id}" hidden>Add a note before you decide.</span></div>
        <div class="row"><button class="btn good" type="button" data-approve="${id}" ${gate("approve")}>Approve</button><button class="btn bad" type="button" data-reject="${id}" ${gate("approve")}>Reject</button></div>
        <div class="row">${api("POST /v1/escalations/{id}/approve")}${api("…/reject")}</div>
        ${can("approve") ? "" : `<span class="hint">Only the approver role can decide. Operators can see requests but cannot approve them.</span>`}`
      : `<span class="eyebrow">Decided</span><div class="sm">${e.status === "rejected" ? "Rejected" : "Approved"} by <b>${esc(e.decided_by || "—")}</b> at <span class="mono">${esc(utcFull(e.decided_at))}</span></div>
         ${e.status === "used" ? `<span class="hint">Used by ${esc(e.used_by || "the agent's retry")}.</span>` : ""}`}
    </div></article>`;
}
function viewApprovals() {
  const pending = S.esc;
  const done = S.escDone || [];
  return `${head("Approvals", "Requests the policy sends to a person: risky capabilities, spends above a threshold, and actions derived from untrusted web or email content.", api("GET /v1/escalations?status=pending"))}
  ${pending ? `<section class="approvals">${pending.length ? pending.map(escCard).join("") : `<div class="panel empty">Nothing is waiting. New requests appear here and on the Overview.</div>`}</section>` : loadingOr("esc", "approval requests")}
  ${done.length ? `<h2>Recently decided</h2><section class="approvals">${done.map(escCard).join("")}</section>` : ""}`;
}

/* ---------- agents ---------- */
function sparkFor(cls) {
  const now = Date.now(), H = 24;
  const counts = new Array(H).fill(0);
  S.feed.forEach((d) => {
    if (d.kind !== "decision" || principal(d).agent_class !== cls) return;
    const age = (now - Date.parse(d.ts)) / 3600000;
    if (age >= 0 && age < H) counts[H - 1 - Math.floor(age)] += 1;
  });
  const total = counts.reduce((a, b) => a + b, 0);
  const max = Math.max(1, ...counts), W = 220, Hh = 26;
  const xy = counts.map((v, i) => [i * (W / (H - 1)), Hh - 3 - (v / max) * (Hh - 6)]);
  const line = xy.map((p, i) => (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1)).join(" ");
  const last = xy[xy.length - 1];
  return `<svg class="spark" viewBox="0 0 ${W} ${Hh}" preserveAspectRatio="none" aria-hidden="true"><path class="area" d="${line} L${W} ${Hh} L0 ${Hh} Z"/><path class="line" d="${line}" vector-effect="non-scaling-stroke"/><circle class="dot" cx="${(last[0] - 2).toFixed(1)}" cy="${last[1].toFixed(1)}" r="2.5"/></svg><small>${total ? `${fmt(total)} decisions in the last 24 h of loaded records` : "No decisions in the loaded records"}</small>`;
}
function parseWindows(time) {
  if (!time || !Array.isArray(time.windows) || !time.windows.length) return null;
  return time.windows.map((w) => {
    const m = /^(\d{1,2}):(\d{2})-(\d{1,2}):(\d{2})$/.exec(String(w.hours || "00:00-24:00"));
    const start = m ? Number(m[1]) + Number(m[2]) / 60 : 0, end = m ? Number(m[3]) + Number(m[4]) / 60 : 24;
    return { days: (w.days || ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]).map((d) => String(d).toLowerCase()), start, end };
  });
}
function weekGrid(time) {
  const wins = parseWindows(time);
  const days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
  const now = new Date(); const nd = days[(now.getUTCDay() + 6) % 7], nh = now.getUTCHours();
  const on = (d, h) => !wins || wins.some((w) => w.days.includes(d) && (w.end > w.start ? h + 0.5 > w.start && h + 0.5 < w.end : h + 0.5 > w.start || h + 0.5 < w.end));
  let s = `<div class="week" aria-label="Allowed hours, UTC"><span></span>${Array.from({ length: 24 }, (_, h) => `<span class="hdr">${h % 6 === 0 ? String(h).padStart(2, "0") : ""}</span>`).join("")}`;
  days.forEach((d) => { s += `<span>${d}</span>` + Array.from({ length: 24 }, (_, h) => `<span class="c ${on(d, h) ? "on" : ""} ${d === nd && h === nh ? "now" : ""}" title="${d} ${String(h).padStart(2, "0")}:00"></span>`).join(""); });
  return s + "</div>";
}
function windowsText(time) {
  const wins = parseWindows(time);
  if (!wins) return "No window: any time.";
  return wins.map((w) => `${w.days.join(", ")} ${String(Math.floor(w.start)).padStart(2, "0")}:${String(Math.round((w.start % 1) * 60)).padStart(2, "0")}–${String(Math.floor(w.end)).padStart(2, "0")}:${String(Math.round((w.end % 1) * 60)).padStart(2, "0")}`).join("; ") + ". The outlined cell is now.";
}
function capMatches(pattern, cap) { return pattern === cap || (pattern.endsWith("*") && cap.startsWith(pattern.slice(0, -1))); }
function grantSummary(g) {
  if (!g) return "—";
  const caps = Object.entries(g.capabilities || {}).map(([c, v]) => `${c}:${(v || []).join("|")}`).join(", ");
  return `${caps || "no capabilities"} · ${g.ceiling || "—"} · reach ${(g.reach || []).join(", ") || "none"}`;
}
function instancesFor(cls) {
  const set = new Set();
  S.feed.forEach((d) => { const p = principal(d); if (p.agent_class === cls && p.agent_instance) set.add(p.agent_instance); });
  return [...set].sort();
}
function viewAgents() {
  const pol = S.policy;
  if (!pol) return head("Agents & grants", "Each agent class, the identities bound to it, and exactly what its grant allows on each axis.") + loadingOr("policy", "the policy");
  const agents = pol.agents || {};
  const names = Object.keys(agents);
  if (!S.selectedClass || !agents[S.selectedClass]) S.selectedClass = names[0] || null;
  const k = S.selectedClass;
  const enroll = `<button class="btn primary" type="button" data-enroll ${gate("enroll")}>Enroll an agent</button>${api("POST /v1/agents")}`;
  const top = head("Agents & grants", "Each agent class, the identities bound to it, and exactly what its grant allows on each axis.", enroll);
  if (!k) return top + `<div class="panel empty">No agent classes are enrolled yet. Enroll one: it starts in observe mode, so nothing is blocked while you learn what it does.</div>`;
  const a = agents[k];
  const g = a.grant || {};
  const levels = pol.classification_levels || [];
  const lv = levels.indexOf(g.ceiling);
  const escalate = g.escalate || {};
  const creds = a.credentials || {};
  const tainted = g.tainted_escalate || [];
  const capRows = Object.entries(g.capabilities || {}).map(([c, v]) => `<tr><td class="mono">${esc(c)}</td><td>${(v || []).map((x) => `<span class="tag">${esc(x)}</span>`).join(" ")}</td>
    <td>${creds[c] ? `<span class="mono small">${esc(creds[c].ref)}</span>` : '<span class="muted">none</span>'}</td>
    <td>${Object.keys(escalate.capabilities || {}).some((p) => capMatches(p, c)) ? chip("escalate", "always a person") : tainted.some((t) => capMatches(t, c)) ? chip("escalate", "person if from content") : ""}</td></tr>`).join("") +
    Object.entries(escalate.capabilities || {}).filter(([c]) => !(c in (g.capabilities || {}))).map(([c, v]) => `<tr><td class="mono">${esc(c)}</td><td>${(v || []).map((x) => `<span class="tag">${esc(x)}</span>`).join(" ")}</td><td><span class="muted">none</span></td><td>${chip("escalate", "always a person")}</td></tr>`).join("");
  const budget = g.budget;
  const spend = spendRows(k).filter((r) => !budget || r.currency === budget.currency || r.limit != null);
  const spendPanel = budget || spend.length ? spend.concat(budget && !spend.some((r) => r.currency === budget.currency) ? [{ currency: budget.currency, period: budget.period, limit: budget.limit, spent_day: "0", spent_month: "0" }] : []).map((r) => {
    const limit = Number(r.limit || (budget && budget.currency === r.currency ? budget.limit : NaN));
    const spent = Number(r.period === "month" ? r.spent_month : r.spent_day);
    const above = Number(escalate.above_amount);
    return `<div class="budget-row"><span class="num"><b>${esc(r.period === "month" ? r.spent_month : r.spent_day)}</b> of ${isNaN(limit) ? "no limit" : esc(String(r.limit || budget.limit))} ${esc(r.currency)} this ${esc(r.period || "day")}</span>${isNaN(limit) ? "" : `<span class="muted num">${esc((limit - spent).toFixed(2))} left</span>`}</div>
      ${isNaN(limit) ? "" : `<div class="budget-meter"><i class="${spent > limit ? "over" : ""}" data-w="${pct(spent, limit)}"></i>${!isNaN(above) && above < limit ? `<b data-left="${pct(above, limit)}" title="Single spends above ${esc(escalate.above_amount)} go to a person"></b>` : ""}</div>`}`;
  }).join("") + (escalate.above_amount ? `<p class="hint m0">The orange mark: any single spend above ${esc(escalate.above_amount)} goes to a person. Spend is charged to every link of a delegation chain.</p>` : "")
    : `<p class="muted m0">No budget. Without a budget this class cannot spend at all.</p>`;
  const instances = instancesFor(k);
  const frozenHere = (S.freezes ? S.freezes.instances || [] : []).map((f) => f.agent_instance);
  const allInst = [...new Set(instances.concat(frozenHere.filter((i) => instances.includes(i))))];
  const classFrozen = isFrozenClass(k);
  return `${top}
  <div class="agents">
    <div class="class-list">${names.map((name) => `<button type="button" class="class-item" data-class-pick="${esc(name)}" aria-pressed="${name === k}">
      <span class="top"><b>${esc(name)}</b>${classMode(name, agents[name])}</span>
      <small>${esc(agents[name].description || "")}</small>${sparkFor(name)}</button>`).join("")}</div>
    <div class="detail">
      <div class="detail-head"><div><div class="row"><h2 class="big">${esc(k)}</h2>${classMode(k, a)}</div>
        <p class="muted m0 mt4">${esc(a.description || "")}</p></div>
        <div class="row"><button class="btn bad" type="button" data-freeze-class="${esc(k)}" ${gate("freeze")}>${classFrozen ? "Unfreeze class" : "Freeze class"}</button>${api(classFrozen ? "POST /v1/unfreeze" : "POST /v1/freeze")}</div></div>
      <div id="freeze-slot"></div>
      ${proposalPanel(k, a)}
      <section class="panel"><header><h2>Capabilities</h2><span class="muted small">Anything not listed is denied</span></header>
        <div class="body table-wrap">${capRows ? `<table><thead><tr><th>Capability</th><th>Verbs</th><th>Brokered credential</th><th>Human review</th></tr></thead><tbody>${capRows}</tbody></table>` : `<p class="muted m0">No capabilities. Every request from this class is denied${a.mode === "observe" ? " once it is enforced" : ""}.</p>`}</div></section>
      <div class="grid-2">
        <section class="panel"><header><h2>Classification ceiling</h2></header><div class="body"><div class="ceiling">${levels.map((l, i) => `<span class="${i < lv ? "on" : i === lv ? "top" : ""}">${esc(l)}</span>`).join("")}</div>
          <p class="hint m0 mt8">${g.ceiling ? `Data above <b>${esc(g.ceiling)}</b> is denied on the classification axis.` : "No ceiling set."}</p></div></section>
        <section class="panel"><header><h2>Reach</h2></header><div class="body row">${(g.reach || []).length ? g.reach.map((r) => `<span class="tag">${esc(r)}</span>`).join("") : '<span class="muted sm">No reach: every target is denied.</span>'}</div></section>
        <section class="panel"><header><h2>Time windows</h2><span class="muted small">UTC</span></header><div class="body">${weekGrid(g.time)}<p class="hint m0 mt8">${esc(windowsText(g.time))}</p></div></section>
        <section class="panel"><header><h2>Spend</h2>${api("GET /v1/spend")}</header><div class="body">${spendPanel}</div></section>
      </div>
      <section class="panel"><header><h2>Identities and instances</h2></header><div class="body flow">
        <div><div class="eyebrow mb8">Bound identities</div><div class="stack-sm">${(a.identities || []).map((i) => `<span class="mono small wrap-any">${esc(i)}</span>`).join("") || '<span class="muted sm">None</span>'}</div></div>
        ${(a.versions || []).length ? `<div><div class="eyebrow mb8">Pinned versions</div><div class="stack-sm">${a.versions.map((v) => `<span class="mono small wrap-any">${esc(v)}</span>`).join("")}</div></div>` : ""}
        ${allInst.length ? `<div class="table-wrap"><table><thead><tr><th>Instance seen recently</th><th>State</th><th></th></tr></thead><tbody>${allInst.map((i) => `<tr><td class="mono">${esc(i)}</td><td>${isFrozenInstance(i) || classFrozen ? chip("frozen", "frozen") : chip("allow", "active")}</td>
          <td class="right"><button class="btn" type="button" data-replay="${esc(i)}" ${gate("feed")}>Replay</button> <button class="btn bad" type="button" data-freeze-inst="${esc(i)}" ${gate("freeze")}>${isFrozenInstance(i) ? "Unfreeze" : "Freeze"}</button>${can("release") ? ` <button class="btn" type="button" data-release="${esc(i)}">Release name</button>` : ""}</td></tr>`).join("")}</tbody></table></div>`
          : `<p class="muted sm m0">No instance of this class appears in the records loaded in this session.</p>`}
      </div></section>
    </div>
  </div>`;
}
function grantLines(g, prefix) {
  const out = [];
  Object.entries((g && g.capabilities) || {}).forEach(([c, v]) => out.push([`capabilities.${c}`, `[${(v || []).join(", ")}]`]));
  if (g && g.ceiling) out.push(["ceiling", g.ceiling]);
  ((g && g.reach) || []).forEach((r) => out.push([`reach`, r]));
  if (g && g.time) out.push(["time", JSON.stringify(g.time)]);
  if (g && g.budget) out.push(["budget", `${g.budget.limit} ${g.budget.currency} per ${g.budget.period}`]);
  // One line per escalation rule, so a field the server omits instead of sending as null compares equal.
  if (g && g.escalate && g.escalate.above_amount != null) out.push(["escalate.above_amount", String(g.escalate.above_amount)]);
  Object.entries((g && g.escalate && g.escalate.capabilities) || {}).forEach(([c, v]) => out.push([`escalate.capabilities.${c}`, `[${(v || []).join(", ")}]`]));
  if (g && (g.tainted_escalate || []).length) out.push(["tainted_escalate", `[${g.tainted_escalate.join(", ")}]`]);
  return out.map(([k, v]) => `${prefix}${k}: ${v}`);
}
function proposalPanel(k, a) {
  if (!can("propose") && a.mode !== "observe") return "";
  const prop = S.proposals[k];
  const intro = a.mode === "observe"
    ? "This class is observed: everything is recorded and nothing it is entitled to try is blocked. Build a grant from what it actually did, review it, then enforce."
    : "Build a grant from this class's recorded activity to compare with its current grant.";
  if (!prop) {
    return `<section class="panel ${a.mode === "observe" ? "observe-edge" : ""}"><header><h2>Proposed grant</h2>${api("GET /v1/policy/propose")}</header>
      <div class="body flow"><p class="m0">${esc(intro)}</p>
      <div class="row"><button class="btn ${a.mode === "observe" ? "primary" : ""}" type="button" data-propose="${esc(k)}" ${gate("propose")}>Build proposal from activity</button></div></div></section>`;
  }
  if (prop.error) return `<section class="panel"><header><h2>Proposed grant</h2></header><div class="body"><div class="notice bad">${esc(prop.error)}</div></div></section>`;
  if (!prop.result || typeof prop.result !== "object") {
    return `<section class="panel"><header><h2>Proposed grant</h2></header><div class="body"><div class="notice bad">The broker did not return the merged grant ("result"), so this console cannot show what applying would enforce. Upgrade the broker.</div></div></section>`;
  }
  // "result" is what applying enforces: the current grant plus the proposal. It only ever adds;
  // a line present now but missing from "result" is a broker bug, shown in red, and blocks Apply.
  const cur = new Set(grantLines(a.grant, ""));
  const next = new Set(grantLines(prop.result, ""));
  const lines = [...new Set([...cur, ...next])].sort().map((l) => cur.has(l) && next.has(l) ? `<div class="ctx">  ${esc(l)}</div>` : cur.has(l) ? `<div class="del">- ${esc(l)}   (bug: would be removed)</div>` : `<div class="add">+ ${esc(l)}</div>`).join("");
  const removes = [...cur].filter((l) => !next.has(l));
  const w = prop.window || {};
  return `<section class="panel ${a.mode === "observe" ? "observe-edge" : ""}"><header><h2>Proposed grant</h2><div class="row">${a.mode === "observe" ? chip("observe", "observed") : ""}${api("GET /v1/policy/propose")}</div></header>
    <div class="body flow">
      <p class="m0">From ${fmt(prop.observed_actions)} allowed requests${w.first ? ` between ${esc(utcFull(w.first))} and ${esc(utcFull(w.last))}` : ""}. ${fmt(prop.would_have_been_denied_or_escalated)} of them would have been denied or escalated under the current grant. Identity, binding, frozen and chain denials are never turned into grants.</p>
      <div class="diff">${lines || '<div class="ctx">The current grant is empty and no activity was recorded.</div>'}${a.mode === "observe" ? '<div class="add">+ mode: enforce</div>' : ""}</div>
      ${removes.length ? `<div class="notice bad"><b>The broker's merged grant drops ${fmt(removes.length)} existing line${removes.length > 1 ? "s" : ""}.</b><span>Applying should only add to the grant. This is a broker bug, so Apply is blocked. Report it, and change the policy file on the node instead.</span></div>`
      : `<div id="apply-slot">${S.applyPending === k ? `<div class="inline-confirm"><span class="sm">From now on, any ${esc(k)} request outside this grant is <b>denied</b>. Apply?</span>
          <div class="row"><button class="btn primary" type="button" data-apply-go="${esc(k)}">Apply and enforce</button><button class="btn" type="button" data-apply-cancel>Cancel</button></div></div>`
        : `<div class="row"><button class="btn primary" type="button" data-apply="${esc(k)}" ${gate("apply")}>Apply and enforce</button>${api("POST /v1/policy/propose/apply")}<span class="hint">Writes the grant, switches ${esc(k)} to enforce, bumps the policy version and reloads.</span></div>`}</div>`}
    </div></section>`;
}

/* ---------- policy ---------- */
function yaml(v, ind) {
  const pad = "  ".repeat(ind);
  if (v === null || v === undefined) return "null";
  if (Array.isArray(v)) {
    if (!v.length) return "[]";
    if (v.every((x) => x === null || typeof x !== "object")) return "[" + v.map(scalar).join(", ") + "]";
    return "\n" + v.map((x) => `${pad}- ${yaml(x, ind + 1).replace(/^\n\s*/, "")}`).join("\n");
  }
  if (typeof v === "object") {
    const keys = Object.keys(v);
    if (!keys.length) return "{}";
    return "\n" + keys.map((k) => `${pad}${k}: ${yaml(v[k], ind + 1)}`.replace(/: \n/, ":\n")).join("\n");
  }
  return scalar(v);
}
function scalar(x) {
  if (typeof x === "string") return /^[\w.:@/*+-]+$/.test(x) && !/^(true|false|null|\d[\d.]*)$/.test(x) ? x : JSON.stringify(x);
  return String(x);
}
function viewPolicy() {
  const pol = S.policy;
  const history = S.feed.filter((d) => d.kind === "control" && (d.action || {}).capability === "aab.policy.activate");
  const top = head("Policy", "One versioned file holds every grant. A reload that fails validation is refused and the active version keeps running.",
    `<button class="btn" type="button" data-reload ${gate("reload")}>Reload from disk</button>${api("POST /v1/policy/reload")}`);
  if (!pol) return top + loadingOr("policy", "the policy");
  const d = pol.decisions || {}, del = pol.delegation || {}, fed = pol.federation || {};
  return `${top}
  <div class="grid-3">
    <section class="panel"><header><h2>Active policy</h2><span class="mono">${esc(pol.policy_version)}</span></header>
      <div class="body"><pre class="json">${esc(yaml(pol, 0).replace(/^\n/, ""))}</pre></div></section>
    <section class="panel"><header><h2>Activations</h2><span class="muted small">from the records loaded in this session</span></header>
      <div class="body">${history.length ? `<div class="timeline">${history.slice(0, 20).map((h, i) => `<div class="tl"><span class="t">${esc(utcFull(h.ts).slice(5, 16))}</span><span class="d"><i class="${i === 0 ? "accent" : ""}"></i></span>
        <div class="c"><span class="mono weight-600">${esc(h.policy_version || "")}</span> <span class="muted small">by ${esc(h.human_actor || "—")}</span>${h.detail && h.detail.agents ? `<div class="sm">${esc([].concat(h.detail.agents).join(", "))}</div>` : ""}</div></div>`).join("")}</div>`
        : `<p class="muted sm m0">No policy activation appears in the loaded records. Earlier activations are in the ledger: replay or export it.</p>`}</div></section>
  </div>
  <section class="panel"><header><h2>Node-wide settings</h2></header><div class="body"><dl class="kv">
    <dt>Classification levels</dt><dd>${esc((pol.classification_levels || []).join(" < "))}</dd>
    <dt>Decision lifetime</dt><dd class="num">${fmt(d.ttl_s)} s. An enforcement point must act within this.</dd>
    <dt>Approval lifetime</dt><dd class="num">${fmt(d.approval_ttl_s)} s, usable once</dd>
    <dt>Delegation</dt><dd>${esc((del.capabilities || []).join(", ") || "none")} creates a link · max age ${fmt(del.max_age_s)} s · max depth ${fmt(del.max_depth)}</dd>
    <dt>Federation</dt><dd>${fmt(Object.keys(fed.peers || {}).length)} pinned peers · minimum reputation ${fed.min_reputation == null ? "not set" : esc(fed.min_reputation)}</dd>
  </dl></div></section>`;
}

/* ---------- ledger ---------- */
function viewLedger() {
  const v = S.verify;
  const recent = S.feed.slice(0, 7).reverse();
  const insts = new Set();
  S.feed.forEach((d) => { if (principal(d).agent_instance) insts.add(principal(d).agent_instance); });
  const verifyText = S.verifying ? "Checking every record's signature and hash link…"
    : !v ? "Not verified in this session yet."
    : v.ok ? `Verified at <b>${esc(v.at)}</b>: <span class="num">${fmt(v.count)}</span> records, every signature valid, no breaks in the chain.`
    : `Verification at ${esc(v.at)} failed at seq <b>${fmt(v.first_bad_seq)}</b>: ${esc(v.reason)}. ${fmt(v.count)} records before it are intact.`;
  return `${head("Evidence ledger", "Every decision and every administrative action, signed by the node key and chained by hash. Records cannot be changed or deleted.",
    `<button class="btn" type="button" data-export ${gate("export")}>Export JSONL</button>${api("GET /v1/ledger/export")}`)}
  <section class="panel"><header><h2>Integrity</h2>${api("GET /v1/ledger/verify")}</header>
    <div class="body flow">
      <div class="row between"><div class="${v && !v.ok ? "error sm" : "sm"}">${verifyText}</div>
        <button class="btn primary" type="button" data-verify ${S.verifying ? "disabled" : gate("verify")}>Verify now</button></div>
      <dl class="kv"><dt>Node</dt><dd class="mono">${esc(ME.node_id)}</dd>${v ? `<dt>Head</dt><dd class="mono">${esc(v.head)}</dd>` : ""}<dt>Records</dt><dd class="num">${fmt(S.health && S.health.ledger ? S.health.ledger.seq : null)}</dd></dl>
    </div></section>
  <section class="panel"><header><h2>Latest records</h2><span class="muted small">each record carries the hash of the one before</span></header>
    <div class="body">${recent.length ? `<div class="chain">${recent.map((r, i) => `${i ? '<span class="link-arrow" aria-hidden="true">→</span>' : ""}<button type="button" class="block clickable" data-decision="${esc(r.seq)}">
      <span class="seq num">${fmt(r.seq)}</span><span>${outcomeChip(r)}</span><span class="h">prev ${esc(String(r.prev_hash || "").slice(7, 15))}…</span><span class="h">sig ${esc(String(r.signature || "").slice(8, 16))}…</span></button>`).join("")}</div>` : `<p class="muted sm m0">No records loaded yet.</p>`}</div></section>
  <section class="panel"><header><h2>Replay an instance</h2>${api("GET /v1/replay?agent_instance=")}</header>
    <div class="body flow">
      <div class="row"><input type="text" id="replay-input" list="replay-list" placeholder="agent instance" value="${esc(S.replay || "")}" autocomplete="off" aria-label="Agent instance"><datalist id="replay-list">${[...insts].sort().map((i) => `<option value="${esc(i)}"></option>`).join("")}</datalist>
        <button class="btn" type="button" data-replay-go ${gate("feed")}>Replay</button></div>
      <div id="replay-out">${replayHtml()}</div>
    </div></section>
  <section class="panel"><header><h2>Check a decision someone sent you</h2>${api("POST /v1/decisions/verify")}</header>
    <div class="body flow">
      <p class="m0 sm muted">Paste a signed decision (the JSON a broker returned to an enforcement point). It is checked against this node's key, or a pinned peer's.</p>
      <textarea class="tall" id="decision-json" spellcheck="false" aria-label="Signed decision JSON"></textarea>
      <div class="row"><button class="btn" type="button" data-check-decision>Check signature</button></div>
      <div id="decision-check">${S.decisionCheck || ""}</div>
    </div></section>`;
}
function replayHtml() {
  if (!S.replay) return `<p class="muted m0 sm">Enter an instance to see its history in order, with delegation links and freezes.</p>`;
  if (!S.replayRecords) return `<p class="muted m0 sm">Loading ${esc(S.replay)}…</p>`;
  if (S.replayRecords.error) return `<div class="notice bad">${esc(S.replayRecords.error)}</div>`;
  const rows = S.replayRecords.records.slice(-50).reverse();
  if (!rows.length) return `<p class="muted m0 sm">No records for ${esc(S.replay)}.</p>`;
  return `<p class="hint m0">${fmt(S.replayRecords.count)} records${S.replayRecords.count > 50 ? "; the latest 50 are shown" : ""}.</p><div class="timeline">${rows.map((d) => {
    const dot = d.kind !== "decision" ? "accent" : d.decision === "allow" ? (d.would_be && d.would_be !== "allow" ? "observe" : "allow") : d.decision === "deny" ? "deny" : "escalate";
    const act = d.action || {};
    return `<div class="tl"><span class="t">${esc(utcFull(d.ts).slice(5, 19))}</span><span class="d"><i class="${esc(dot)}"></i></span>
    <div class="c"><button class="link mono" type="button" data-decision-replay="${esc(d.seq)}">${esc(act.capability || d.kind)}${act.verb ? ":" + esc(act.verb) : ""}</button> → ${outcomeChip(d)} <span class="muted mono small">${esc(short((d.resource || {}).id || d.reason || "", 30, 6))}</span></div></div>`;
  }).join("")}</div>`;
}
async function runReplay(inst) {
  S.replay = inst; S.replayRecords = null;
  if (S.view !== "ledger") { location.hash = "#ledger"; } else { const o = $("replay-out"); if (o) o.innerHTML = replayHtml(); }
  try {
    const r = await call("GET", P.replay, { query: { agent_instance: inst, limit: 1000 } });
    S.replayRecords = { records: r.records || [], count: r.count || 0 };
  } catch (e) {
    S.replayRecords = { error: e.message };
  }
  const o = $("replay-out"); if (o) o.innerHTML = replayHtml();
}

/* ---------- federation ---------- */
function viewFederation() {
  const pol = S.policy;
  const fed = (pol && pol.federation) || {};
  const peers = Object.entries(fed.peers || {});
  const q = S.quarantine;
  return `${head("Federation", "Peer nodes you trust, the most their agents may ever do here, and what discovery refused. A peer's allow is evidence, never authority.",
    `<button class="btn primary" type="button" data-discover ${gate("discover")}>Run discovery</button>${api("POST /v1/federation/discover")}`)}
  <section class="panel"><header><h2>Pinned peers</h2></header><div class="body table-wrap">${!pol ? loadingOr("policy", "the policy") : peers.length ? `<table>
    <thead><tr><th>Peer</th><th>Ceiling for its agents</th><th>Trust</th></tr></thead>
    <tbody>${peers.map(([name, p]) => `<tr><td><b>${esc(name)}</b><span class="sub mono" title="${esc(p.node_id)}">${esc(short(p.node_id, 16, 6))}</span><span class="sub">${esc(p.endpoint || "")}</span></td>
      <td class="wide">${esc(grantSummary(p.ceiling))}</td><td class="num">${p.trust == null ? "—" : esc(Number(p.trust).toFixed(2))}<div class="meter narrow"><i data-w="${pct(Number(p.trust) || 0, 1)}"></i></div></td></tr>`).join("")}</tbody></table>
    <p class="hint m0 mt8">Minimum reputation to engage: ${fed.min_reputation == null ? "not set" : esc(fed.min_reputation)}.</p>`
    : `<p class="muted sm m0">No peers are pinned. Add them under federation.peers in the policy file.</p>`}</div></section>
  <section class="panel"><header><h2>Quarantine</h2>${api("GET /v1/federation/quarantine")}</header><div class="body table-wrap">${!q ? loadingOr("quarantine", "the quarantine") : q.length ? `<table>
    <thead><tr><th>When</th><th>From</th><th>Issuer</th><th>Why it was refused</th></tr></thead>
    <tbody>${q.slice().reverse().map((x) => `<tr><td class="mono">${esc(utcFull(x.at))}</td><td class="mono">${esc(x.source)}</td><td class="mono">${esc(short(x.issuer || "—", 16, 6))}</td><td>${chip("deny", x.reason)}</td></tr>`).join("")}</tbody></table>`
    : `<p class="muted sm m0">Nothing is quarantined.</p>`}</div></section>
  ${pol && fed.publish && Object.keys(fed.publish).length ? `<section class="panel"><header><h2>Published to peers</h2></header><div class="body"><dl class="kv">${Object.entries(fed.publish).map(([k, v]) =>
    `<dt>${esc(k)}</dt><dd>${esc((v.capabilities || []).join(", "))}${(v.endpoints || []).length ? " · " + esc(v.endpoints.join(", ")) : ""}${v.lifetime_days ? ` · cards live ${esc(v.lifetime_days)} days` : ""}</dd>`).join("")}</dl></div></section>` : ""}`;
}

/* ---------- access ---------- */
function viewAccess() {
  const peps = S.peps;
  return `${head("Access & enforcement points", "Who may call this node and with which role. Each enforcement point has its own token, so the ledger names which one asked.",
    `<button class="btn primary" type="button" data-token ${gate("tokens")}>Create token</button>`)}
  <section class="panel"><header><h2>Enforcement points</h2>${api("GET /v1/peps")}</header><div class="body table-wrap">${!peps ? loadingOr("peps", "the enforcement points") : peps.length ? `<table>
    <thead><tr><th>Name</th><th>Last decision</th><th>Decisions (24 h)</th><th>Outages (24 h)</th></tr></thead>
    <tbody>${peps.map((p) => `<tr><td><b>${esc(p.name)}</b></td><td class="mono">${p.last_decision_at ? esc(utcFull(p.last_decision_at)) : '<span class="muted">none yet</span>'}</td><td class="num">${fmt(p.decisions_24h)}</td>
      <td>${p.outages_24h ? chip("escalate", `${p.outages_24h} journaled, reported on recovery`) : chip("allow", "none")}</td></tr>`).join("")}</tbody></table>`
    : `<p class="muted sm m0">No enforcement point has a token yet.</p>`}</div></section>
  ${tokensPanel()}
  <section class="panel"><header><h2>What each role can do</h2></header><div class="body table-wrap"><table>
    <thead><tr><th>Role</th><th>Can</th></tr></thead><tbody>
    <tr><td><span class="tag">operator</span></td><td>Freeze and unfreeze, reload policy, review and apply proposed grants, enroll agents, release instance names, list and revoke tokens, reload the tokens file, watch decisions, verify the ledger, run discovery. Cannot approve. Unfreeze, apply, release and revoke ask for the token again and a reason.</td></tr>
    <tr><td><span class="tag">approver</span></td><td>See and decide approval requests. Nothing else.</td></tr>
    <tr><td><span class="tag">auditor</span></td><td>Read decisions, replay, verify and export the ledger, list tokens, read quarantine. Changes nothing.</td></tr>
    <tr><td><span class="tag">pep</span></td><td>Ask for decisions, redeem brokered credentials, report outages. A machine role: never used by a person, cannot sign in here.</td></tr>
    <tr><td><span class="tag">responder</span></td><td>Freeze, and lift only a freeze a responder placed (an automated responder such as AgentXDR). A machine role: cannot sign in here.</td></tr>
    </tbody></table></div></section>`;
}

function tokenState(t) {
  if (t.revoked) return chip("deny", "revoked");
  if (t.expired) return chip("deny", "expired");
  return chip("allow", "active");
}
function tokensPanel() {
  const writes = ME.admin_writes;
  const actions = can("tokens") ? `<button class="btn" type="button" data-tokens-reload ${can("tokens-reload") ? (writes ? "" : 'disabled title="Needs AAB_ADMIN_WRITES=1 on the node"') : gate("tokens-reload")}>Reload tokens file</button>${api("POST /v1/tokens/reload")}` : "";
  if (!can("tokens")) return `<section class="panel"><header><h2>API tokens</h2>${api("GET /v1/tokens")}</header><div class="body"><p class="muted sm m0">Only operators and auditors can list tokens.</p></div></section>`;
  const list = S.tokens;
  const rows = !list ? loadingOr("tokens", "the tokens") : `<table>
    <thead><tr><th>Name</th><th>Roles</th><th>Expires</th><th>State</th><th>Last used</th><th></th></tr></thead>
    <tbody>${list.map((t) => `<tr><td><b>${esc(t.name)}</b>${t.name === ME.name ? ' <span class="muted small">(you)</span>' : ""}${t.machine ? '<span class="sub">machine token</span>' : ""}
      ${(t.freezes || []).length ? `<span class="sub">Freezes in place: ${t.freezes.map((f) => `<span class="mono">${esc(f.agent_class || f.agent_instance)}</span>${f.reason ? ` (${esc(f.reason)})` : ""}`).join(", ")}</span>` : t.freezes ? '<span class="sub">No freezes in place</span>' : ""}</td>
      <td>${(t.roles || []).map((r) => `<span class="tag">${esc(r)}</span>`).join(" ")}</td>
      <td class="mono">${t.expires_at ? esc(utcFull(t.expires_at)) : '<span class="muted">never</span>'}</td>
      <td>${tokenState(t)}${t.revoked && t.revoked_by ? `<span class="sub">by ${esc(t.revoked_by)}${t.revoked_at ? " · " + esc(utcFull(t.revoked_at)) : ""}</span>` : ""}</td>
      <td class="mono">${t.last_used_at ? esc(utcFull(t.last_used_at)) : '<span class="muted">not since the node started</span>'}</td>
      <td class="right">${t.revoked ? "" : `<button class="btn bad" type="button" data-revoke="${esc(t.name)}" ${gate("revoke")}>Revoke</button>`}</td></tr>`).join("")}</tbody></table>`;
  return `<section class="panel"><header><h2>API tokens</h2><div class="row">${actions}${api("GET /v1/tokens")}</div></header><div class="body table-wrap flow">${rows}
    <div id="tokens-slot"></div>
    <p class="hint m0">Tokens are minted on the node (<span class="mono">aab token create</span>) and stored only as hashes; the console never shows or creates one. Revoking takes effect at once and survives a restart. Last use is kept in memory since the node started.
      This node ${writes ? "allows admin writes, so the tokens file can be reloaded from here" : "does not allow admin writes (AAB_ADMIN_WRITES), so reload the tokens file by restarting the node; revoking still works"}.</p></div></section>`;
}

/* ---------- step-up: the caller's own token again plus a reason, checked by the node ---------- */
let STEP = null;
function stepUpModal(o) {
  STEP = o;
  overlay(`<div class="scrim" data-close></div><div class="modal" role="dialog" aria-modal="true" aria-labelledby="su-h">
    <header><h2 id="su-h">${esc(o.title)}</h2><button class="close" type="button" data-close aria-label="Close">×</button></header>
    <form class="content" id="stepup-form" autocomplete="off" novalidate>
      <p class="m0 sm">${o.what}</p>
      <div class="field"><label for="su-reason">Reason for the ledger</label><textarea id="su-reason" maxlength="${STEP_UP_MAX}"></textarea>
        <span class="hint">${STEP_UP_MIN} to ${STEP_UP_MAX} characters, recorded with your name in a signed record.</span></div>
      <div class="field"><label for="su-token">Re-enter your token</label><input type="password" id="su-token" autocomplete="off" spellcheck="false">
        <span class="hint">Your own token again. The node checks it for this change only; it is not kept.</span></div>
      <p class="error m0" id="su-err" role="alert" hidden></p>
    </form>
    <footer><button class="btn" type="button" data-close>Cancel</button><button class="btn ${o.danger ? "bad" : "primary"}" type="button" data-stepup-go>${esc(o.confirm)}</button></footer></div>`);
}
async function stepUpGo() {
  const tokEl = $("su-token"), reasonEl = $("su-reason"), er = $("su-err"), btn = document.querySelector("[data-stepup-go]");
  if (!STEP || !tokEl || !reasonEl) return;
  const token = tokEl.value.trim();
  tokEl.value = ""; // never left in the page, whatever happens next
  const reason = reasonEl.value.trim();
  const fail = (msg) => { er.textContent = msg; er.hidden = false; };
  if (reason.length < STEP_UP_MIN || reason.length > STEP_UP_MAX) { fail(`Give a reason of ${STEP_UP_MIN} to ${STEP_UP_MAX} characters.`); return; }
  if (!token) { fail("Re-enter your token to confirm this change."); tokEl.focus(); return; }
  const step = STEP;
  if (btn) btn.disabled = true;
  try {
    await step.run({ token, reason });
    if (STEP === step) closeOverlay();
  } catch (e) {
    if (e.kind === "auth" || !$("su-err")) return;
    fail(e.kind === "forbidden" && e.cli ? `${e.message}. On the node: ${e.cli}` : e.message);
    if (btn) btn.disabled = false;
    $("su-token").focus();
  }
}
async function revokeToken(name, su) {
  const r = await call("POST", fillPath(P.tokenRevoke, { name }), { body: { step_up: su } });
  if (r.own_token) { signOut("You revoked your own token. Sign in with another one."); return; }
  await L.tokens();
  closeOverlay(); render();
  toast(`${name} is revoked. Calls with it are refused from now on.`);
}
async function releaseInstance(inst, su) {
  const r = await call("POST", P.release, { body: { agent_instance: inst, step_up: su } });
  closeOverlay(); render();
  toast(`${inst} is released (record ${r.decision_id || r.seq}). Its next verified use owns the name.`);
}
async function reloadTokens() {
  const slot = $("tokens-slot");
  try {
    const r = await call("POST", P.tokensReload, { body: {} });
    await L.tokens(); render();
    const part = (label, xs) => (xs && xs.length ? ` ${label}: ${xs.join(", ")}.` : "");
    toast(r.unchanged
      ? `Tokens file unchanged: ${r.count} tokens, nothing recorded.`
      : `Tokens file reloaded: ${r.count} tokens.${part("Added", r.added)}${part("Removed", r.removed)}${part("Changed", r.changed)}`);
  } catch (e) {
    if (e.kind === "auth") return;
    const el = $("tokens-slot") || slot;
    if (el) el.innerHTML = e.kind === "forbidden" && e.cli ? cliNotice(e, "Reloading the tokens file") : `<div class="notice bad">${esc(e.message)}</div>`;
  }
}

/* ---------- overlays ---------- */
function overlay(html) {
  const o = $("overlay");
  o.innerHTML = html;
  const f = o.querySelector("input, textarea, [data-close].close, button");
  if (f) f.focus();
}
function closeOverlay() { $("overlay").innerHTML = ""; STEP = null; }
function enrollModal() {
  overlay(`<div class="scrim" data-close></div><div class="modal" role="dialog" aria-modal="true" aria-labelledby="enroll-h">
    <header><h2 id="enroll-h">Enroll an agent</h2><button class="close" type="button" data-close aria-label="Close">×</button></header>
    <form class="content" id="enroll-form" novalidate>
      <p class="muted m0 sm">New classes start in observe mode: everything is recorded and nothing is blocked, except unknown or unverified callers. After a few days, build a proposed grant from its activity and switch to enforce.</p>
      <div class="field"><label for="en-name">Class name</label><input type="text" id="en-name" placeholder="support-triage" autocomplete="off" maxlength="128"></div>
      <div class="field"><label for="en-desc">What it does</label><input type="text" id="en-desc" placeholder="Sorts inbound support tickets" autocomplete="off" maxlength="200"></div>
      <div class="field"><label for="en-id">Identity</label><input type="text" id="en-id" class="mono" placeholder="did:key:z6Mk… or spiffe://…" autocomplete="off" spellcheck="false"><span class="hint">The agent proves this identity on every request: a did:key, a SPIFFE id, or card-issuer:did:key:… for a peer's agent.</span></div>
      <div id="en-out"></div>
    </form>
    <footer><button class="btn" type="button" data-close>Cancel</button><button class="btn primary" type="button" data-enroll-go>Enroll in observe mode</button></footer></div>`);
}
function tokenModal() {
  overlay(`<div class="scrim" data-close></div><div class="modal" role="dialog" aria-modal="true" aria-labelledby="tok-h">
    <header><h2 id="tok-h">Create a token</h2><button class="close" type="button" data-close aria-label="Close">×</button></header>
    <div class="content">
      <div class="field"><label for="tok-name">Name</label><input type="text" id="tok-name" placeholder="jane-approver" autocomplete="off"><span class="hint">The ledger records this name as the person who acted. Give each person their own token.</span></div>
      <div class="field"><span class="label">Roles</span><div class="checks">${TOKEN_ROLES.map((r, i) => `<label><input type="checkbox" id="tok-${r}" ${i === 0 ? "checked" : ""}> ${r}</label>`).join("")}</div></div>
      <div class="field"><label for="tok-exp">Expires after</label><input type="text" id="tok-exp" placeholder="90d" autocomplete="off" maxlength="25"><span class="hint">A lifetime such as 90d or 12h, or a UTC time such as 2027-01-01T00:00:00Z. Empty: no expiry.</span></div>
      <div class="field"><span class="label">Run on the node</span><pre class="cmd" id="tok-cmd"></pre>
        <span class="hint">Tokens are created on the node itself, so a stolen console session cannot mint new credentials. The token prints once; load it with <span class="mono">aab token reload</span> (or Reload tokens file here, where admin writes are on) or a restart.</span></div>
    </div>
    <footer><button class="btn primary" type="button" data-close>Done</button></footer></div>`);
  updTokenCmd();
}
const TOKEN_ROLES = ["approver", "operator", "auditor", "pep", "responder"];
function updTokenCmd() {
  const n = (($("tok-name") || {}).value || "").replace(/[^a-z0-9-]/gi, "");
  const roles = TOKEN_ROLES.filter((r) => $("tok-" + r) && $("tok-" + r).checked);
  const exp = (($("tok-exp") || {}).value || "").replace(/[^0-9A-Za-z:.+-]/g, "");
  const el = $("tok-cmd");
  if (el) el.textContent = `aab token create ${n || "NAME"} --roles ${roles.join(",") || "ROLE"}${exp ? " --expires " + exp : ""}`;
}
function cliNotice(e, what) {
  return `<div class="notice warn"><b>${esc(what)} runs on the node.</b><span>${esc(e.message)}</span>${e.cli ? `<pre class="cmd">${esc(e.cli)}</pre>` : ""}</div>`;
}

/* ---------- actions ---------- */
async function doFreeze(target, isClass, unfreeze, reason, su) {
  const body = isClass ? { agent_class: target } : { agent_instance: target };
  if (su) body.step_up = su; else body.reason = reason;
  await call("POST", unfreeze ? P.unfreeze : P.freeze, { body });
  await L.freezes();
  closeOverlay();
  render();
  toast(unfreeze ? `${target} is unfrozen.` : `${target} is frozen. Its next request is denied.`);
}
function freezeForm(target, isClass) {
  const frozen = isClass ? isFrozenClass(target) : isFrozenInstance(target);
  if (frozen) {
    // Lifting a freeze is a person's destructive change: the node asks for a step-up.
    stepUpModal({
      title: `Unfreeze ${target}`,
      what: `${isClass ? "Every instance of " : ""}<span class="mono">${esc(target)}</span> is decided normally again from its next request.`,
      confirm: "Unfreeze", danger: false,
      run: (su) => doFreeze(target, isClass, true, su.reason, su)
    });
    return;
  }
  const slot = $("drawer-slot") || $("freeze-slot");
  if (!slot) return;
  slot.innerHTML = `<div class="inline-confirm"><label for="fr-reason">${frozen ? "Unfreeze" : "Freeze"} ${isClass ? "every instance of " : ""}<span class="mono">${esc(target)}</span>. Reason for the ledger</label>
    <input type="text" id="fr-reason" maxlength="500" autocomplete="off">
    <span class="hint">${frozen ? "Its next request is decided normally again." : "Its next request is denied, and so is any delegation chain it appears in. Decisions already issued expire within their lifetime."}</span>
    <span class="error" id="fr-err" hidden></span>
    <div class="row"><button class="btn ${frozen ? "primary" : "bad"}" type="button" data-freeze-go="${esc(target)}" data-is-class="${isClass ? 1 : 0}" data-unfreeze="${frozen ? 1 : 0}">${frozen ? "Unfreeze" : "Freeze now"}</button><button class="btn" type="button" data-cancel-slot>Cancel</button></div></div>`;
  $("fr-reason").focus();
}
async function decideEsc(id, approve) {
  const note = ($("note-" + id) || {}).value || "";
  if (!note.trim()) { const er = $("err-" + id); if (er) er.hidden = false; return; }
  try {
    await call("POST", fillPath(approve ? P.approve : P.reject, { id }), { body: { note: note.trim() } });
    await Promise.all([L.esc(), L.escDone()]);
    render();
    toast(approve ? "Approved. The agent can retry this exact request once before the approval expires." : "Rejected. The request stays denied.");
  } catch (e) {
    if (e.kind !== "auth") toast(e.message, true);
  }
}
async function runVerify() {
  S.verifying = true; render();
  try {
    const v = await call("GET", P.ledgerVerify);
    S.verify = Object.assign({}, v, { at: new Date().toISOString().slice(11, 16) + " UTC" });
  } catch (e) {
    if (e.kind !== "auth") toast(e.message, true);
  }
  S.verifying = false;
  if (ME) render();
}
async function exportLedger() {
  try {
    const res = await call("GET", P.ledgerExport, { raw: true });
    const blob = await res.blob();
    const cd = res.headers.get("Content-Disposition") || "";
    const m = /filename="?([\w.-]+)"?/.exec(cd);
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = m ? m[1] : "aab-ledger.jsonl";
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
    toast(`Exported ${(blob.size / 1024).toFixed(0)} KB of ledger records.`);
  } catch (e) {
    if (e.kind !== "auth") toast(e.message, true);
  }
}
async function enroll() {
  const name = $("en-name").value.trim(), desc = $("en-desc").value.trim(), id = $("en-id").value.trim();
  const out = $("en-out");
  const bad = !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(name) ? "Give a class name: letters, digits, dots, dashes or underscores." :
    !/^(did:key:z[1-9A-HJ-NP-Za-km-z]+|spiffe:\/\/\S+|card-issuer:did:key:z[1-9A-HJ-NP-Za-km-z]+)$/.test(id) ? "The identity must be a did:key, a spiffe:// id, or card-issuer:did:key:…" : "";
  if (bad) { out.innerHTML = `<p class="error m0">${esc(bad)}</p>`; return; }
  const body = { agent_class: name, identity: id };
  if (desc) body.description = desc;
  try {
    const r = await call("POST", P.agents, { body });
    await Promise.all([L.policy(), L.health()]);
    S.selectedClass = name;
    closeOverlay(); render();
    toast(`${name} is enrolled in observe mode (policy ${r.policy_version}). Its requests are recorded and not blocked.`);
  } catch (e) {
    if (e.kind === "auth") return;
    out.innerHTML = e.kind === "forbidden" && e.cli ? cliNotice(e, "Enrolling") : `<p class="error m0">${esc(e.message)}</p>`; // 409: class exists or identity bound elsewhere; the server's detail says which
  }
}
async function applyProposal(k, su) {
  const prop = S.proposals[k];
  if (!prop || !prop.proposal_digest) {
    S.applyPending = null;
    await loadProposal(k);
    toast("Review the proposal again before applying it.", true);
    return;
  }
  try {
    // The digest ties the apply to the exact proposal the operator reviewed.
    const r = await call("POST", P.proposeApply, { body: { agent_class: k, proposal_digest: prop.proposal_digest, step_up: su } });
    S.applyPending = null; delete S.proposals[k];
    closeOverlay();
    await Promise.all([L.policy(), L.health()]);
    render();
    toast(`Policy ${r.policy_version} is active. ${k} is now enforced.`);
  } catch (e) {
    if (e.kind === "auth") return;
    if (e.kind === "forbidden" && /^step-up /.test(e.message)) throw e; // shown in the step-up dialog
    S.applyPending = null;
    closeOverlay();
    if (e.status === 409) {
      await loadProposal(k);
      const s409 = $("apply-slot");
      if (s409) s409.insertAdjacentHTML("afterbegin", `<div class="notice warn">The proposed grant changed since you opened it. Review the new proposal.</div>`);
      return;
    }
    render();
    const slot = $("apply-slot");
    if (slot) slot.innerHTML = e.kind === "forbidden" && e.cli ? cliNotice(e, "Applying a grant") : `<div class="notice bad">${esc(e.message)}</div>`;
  }
}
async function loadProposal(k) {
  try {
    S.proposals[k] = await call("GET", P.propose, { query: { agent_class: k } });
  } catch (e) {
    if (e.kind === "auth") return;
    S.proposals[k] = { error: e.message };
  }
  render();
}
async function reloadPolicy() {
  try {
    const r = await call("POST", P.reload);
    await Promise.all([L.policy(), L.health()]);
    render();
    toast(`Reloaded. Policy ${r.policy_version} is active.`);
  } catch (e) {
    if (e.kind !== "auth") toast(e.message, true);
  }
}
async function discover() {
  try {
    const r = await call("POST", P.discover);
    await L.quarantine();
    render();
    const n = r && r.peers ? (Array.isArray(r.peers) ? r.peers.length : Object.keys(r.peers).length) : 0;
    toast(`Discovery finished: ${n} peer${n === 1 ? "" : "s"} asked. Quarantine shows anything refused.`);
  } catch (e) {
    if (e.kind !== "auth") toast(e.message, true);
  }
}
async function checkDecision() {
  const raw = $("decision-json").value.trim();
  let doc;
  try { doc = JSON.parse(raw); } catch (_e) { S.decisionCheck = `<p class="error m0">That is not valid JSON. Paste the whole decision object.</p>`; $("decision-check").innerHTML = S.decisionCheck; return; }
  try {
    const r = await call("POST", P.decisionVerify, { body: doc });
    S.decisionCheck = r.valid ? `<div class="inline-confirm">${chip("allow", "valid")}<span class="sm">Signed by ${esc(r.node_id)}.</span></div>`
      : `<div class="inline-confirm">${chip("deny", "not valid")}<span class="sm">${esc(r.reason)}</span></div>`;
  } catch (e) {
    if (e.kind === "auth") return;
    S.decisionCheck = `<div class="notice bad">${esc(e.message)}</div>`;
  }
  if ($("decision-check")) $("decision-check").innerHTML = S.decisionCheck;
}
async function openRecordById(id) {
  try { openRecord(await call("GET", fillPath(P.record, { id }))); }
  catch (e) { if (e.kind !== "auth") toast(e.message, true); }
}

/* ---------- routing, session ---------- */
const RENDER = { overview: viewOverview, decisions: viewDecisions, approvals: viewApprovals, agents: viewAgents, policy: viewPolicy, ledger: viewLedger, federation: viewFederation, access: viewAccess };
function route() {
  if (!ME) return;
  const want = location.hash.slice(1);
  const views = allowedViews().map((v) => v[0]);
  const view = views.includes(want) ? want : views[0];
  if (want !== view) history.replaceState(null, "", "#" + view);
  const changed = S.view !== view;
  S.view = view;
  render();
  if (changed) { window.scrollTo(0, 0); $("view").focus({ preventScroll: true }); }
  refreshView(false);
}
async function signIn(token) {
  const err = $("signin-error");
  const btn = $("signin-btn");
  err.hidden = true; btn.disabled = true; btn.textContent = "Signing in…";
  SESSION.hold(token);
  let recorded = false;
  try {
    const me = await call("POST", P.consoleSignin, { signingIn: true });
    recorded = true;
    const roles = (me.roles || []).filter((r) => CAPS[r]);
    if (!roles.length) throw new ApiError("forbidden", 403, "no console role");
    ME = { name: me.name, roles, node_id: me.node_id || "", admin_writes: !!me.admin_writes };
    SESSION.start(me.idle_timeout_s);
    S = freshState();
    $("signin").hidden = true; $("app").hidden = false;
    await L.health();
    if (can("esc-view")) L.esc().then(renderNav).catch(() => {});
    route();
    await loadFeedInitial();
    if (S.view === "decisions" || S.view === "ledger" || S.view === "agents" || S.view === "policy") render();
    timers.push(setInterval(pollFeed, 2000));
    timers.push(setInterval(() => refreshView(true), 20000));
    timers.push(setInterval(tickCountdowns, 1000));
    if (can("verify")) runVerify();
  } catch (e) {
    if (recorded && e.kind !== "auth") recordSignout(SESSION.token(), "error");
    SESSION.end(); ME = null;
    showSignin(e.kind === "auth" ? "The broker did not accept this token."
      : e.kind === "cross-site" ? e.message
      : e.kind === "forbidden" ? machineRoleMessage(e.message)
      : e.kind === "network" ? "Cannot reach the broker. Check that it is running." : e.message);
  } finally {
    btn.disabled = false; btn.textContent = "Sign in";
  }
}
function machineRoleMessage(detail) {
  // The node names the machine role(s) in its refusal: "console sign-in refused: responder is a machine role; …".
  const m = /^console sign-in refused: (.+?) is a machine role/.exec(detail || "");
  return `This is a machine token${m ? ` (${m[1]})` : ""}, for an enforcement point or an automated responder such as AgentXDR, not for a person. Sign in with your own operator, approver or auditor token.`;
}
function showSignin(msg) {
  $("app").hidden = true; $("signin").hidden = false; closeOverlay();
  const err = $("signin-error");
  if (msg) { err.textContent = msg; err.hidden = false; } else err.hidden = true;
  $("token-input").value = "";
  $("token-input").focus();
}
/* Record the sign-out at the broker (best effort: the page is leaving either way). */
function recordSignout(token, cause) {
  if (!token) return;
  KIT.send("POST", P.consoleSignout, { token, body: { cause }, keepalive: true }).catch(() => {});
}
function idleSignOut(token) {
  recordSignout(token, "idle");
  signOut("You were signed out after a period without activity. Sign in again.");
}
function signOut(msg, cause) {
  if (cause) recordSignout(SESSION.token(), cause);
  SESSION.end(); ME = null;
  timers.forEach(clearInterval); timers = [];
  S = freshState();
  $("view").innerHTML = ""; $("nav").innerHTML = ""; $("nodebar").innerHTML = "";
  showSignin(msg);
}

/* ---------- events ---------- */
document.addEventListener("submit", (ev) => {
  if (ev.target.id === "signin-form") {
    ev.preventDefault();
    const t = $("token-input").value.trim();
    $("token-input").value = "";
    if (!t) { showSignin("Paste a token first."); return; }
    signIn(t);
  } else if (ev.target.id === "enroll-form") {
    ev.preventDefault(); enroll();
  } else if (ev.target.id === "stepup-form") {
    ev.preventDefault(); stepUpGo();
  }
});
document.addEventListener("click", (ev) => {
  const t = ev.target.closest("button, a, tr.clickable, .scrim");
  if (!t || !ME) return;
  const ds = t.dataset;
  if (t.classList.contains("scrim") || (t.tagName === "BUTTON" && ds.close !== undefined)) { closeOverlay(); return; }
  if (t.id === "signout-btn") { signOut("You signed out.", "user"); return; }
  if (ds.go) {
    if (ds.class) S.selectedClass = ds.class;
    if (ds.outcome) S.filters = { outcome: ds.outcome, surface: "all", cls: "all" };
    if (location.hash === "#" + ds.go) route(); else location.hash = "#" + ds.go;
    return;
  }
  if (ds.classPick) { S.selectedClass = ds.classPick; S.applyPending = null; render(); return; }
  if (ds.decision || ds.decisionReplay) {
    const seq = Number(ds.decision || ds.decisionReplay);
    const rec = S.feed.find((x) => x.seq === seq) || (S.replayRecords && S.replayRecords.records ? S.replayRecords.records.find((x) => x.seq === seq) : null);
    if (rec) openRecord(rec);
    return;
  }
  if (ds.openRecord) { openRecordById(ds.openRecord); return; }
  if (t.id === "live-btn") { S.live = !S.live; render(); if (S.live) pollFeed(); return; }
  if (ds.verifyRecord) { verifyRecord(Number(ds.verifyRecord)); return; }
  if (ds.freezeInst) { freezeForm(ds.freezeInst, false); return; }
  if (ds.freezeClass) { freezeForm(ds.freezeClass, true); return; }
  if (ds.cancelSlot !== undefined) { const c = t.closest(".inline-confirm"); if (c) c.remove(); return; }
  if (ds.freezeGo) {
    const reason = $("fr-reason").value.trim();
    const er = $("fr-err");
    if (!reason) { er.textContent = "Give a reason. It is recorded with your name."; er.hidden = false; return; }
    doFreeze(ds.freezeGo, ds.isClass === "1", ds.unfreeze === "1", reason).catch((e) => { if (e.kind !== "auth" && $("fr-err")) { $("fr-err").textContent = e.message; $("fr-err").hidden = false; } });
    return;
  }
  if (ds.approve) { decideEsc(ds.approve, true); return; }
  if (ds.reject) { decideEsc(ds.reject, false); return; }
  if (ds.propose) { S.proposals[ds.propose] = null; loadProposal(ds.propose); return; }
  if (ds.apply) { S.applyPending = ds.apply; render(); return; }
  if (ds.applyCancel !== undefined) { S.applyPending = null; render(); return; }
  if (ds.applyGo) {
    const k = ds.applyGo;
    stepUpModal({ title: `Apply and enforce ${k}`, what: `From now on, any <span class="mono">${esc(k)}</span> request outside the reviewed grant is <b>denied</b>.`, confirm: "Apply and enforce", danger: false, run: (su) => applyProposal(k, su) });
    return;
  }
  if (ds.stepupGo !== undefined) { stepUpGo(); return; }
  if (ds.release) {
    const inst = ds.release;
    stepUpModal({ title: `Release ${inst}`, what: `Frees the instance name <span class="mono">${esc(inst)}</span> from the identity that first used it. Its next verified, bound use owns it. Use this when the wrong agent took the name.`, confirm: "Release name", danger: true, run: (su) => releaseInstance(inst, su) });
    return;
  }
  if (ds.revoke) {
    const name = ds.revoke;
    const own = ME && name === ME.name;
    stepUpModal({ title: `Revoke ${name}`, what: `Every call with <b>${esc(name)}</b> is refused from now on, on this node, also after a restart. A new token minted on the node under the same name works.${own ? " <b>This is your own token: you will be signed out.</b>" : ""}`, confirm: "Revoke token", danger: true, run: (su) => revokeToken(name, su) });
    return;
  }
  if (ds.tokensReload !== undefined) { reloadTokens(); return; }
  if (ds.reload !== undefined) { reloadPolicy(); return; }
  if (ds.verify !== undefined) { runVerify(); return; }
  if (ds.export !== undefined) { exportLedger(); return; }
  if (ds.discover !== undefined) { t.disabled = true; t.textContent = "Discovering…"; discover(); return; }
  if (ds.replay) { closeOverlay(); runReplay(ds.replay); return; }
  if (ds.replayGo !== undefined) { const v = $("replay-input").value.trim(); if (v) runReplay(v); return; }
  if (ds.checkDecision !== undefined) { checkDecision(); return; }
  if (ds.enroll !== undefined) { enrollModal(); return; }
  if (ds.enrollGo !== undefined) { enroll(); return; }
  if (ds.token !== undefined) { tokenModal(); return; }
});
document.addEventListener("change", (ev) => {
  const id = ev.target.id;
  if (id === "api-toggle") { S.showApi = ev.target.checked; document.body.classList.toggle("show-api", S.showApi); return; }
  if (id === "f-outcome" || id === "f-surface" || id === "f-cls") {
    S.filters[{ "f-outcome": "outcome", "f-surface": "surface", "f-cls": "cls" }[id]] = ev.target.value;
    const b = $("feed-body"); if (b) b.innerHTML = feedRows(filtered());
    return;
  }
  if (id.startsWith("tok-")) updTokenCmd();
});
document.addEventListener("input", (ev) => {
  if (ev.target.id === "tok-name" || ev.target.id === "tok-exp") updTokenCmd();
  if (ev.target.id === "su-reason" || ev.target.id === "su-token") { const er = $("su-err"); if (er) er.hidden = true; }
  if (ev.target.id && ev.target.id.startsWith("note-")) { const er = $("err-" + ev.target.id.slice(5)); if (er) er.hidden = true; }
});
document.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape" && $("overlay").firstChild) { closeOverlay(); return; }
  if (ev.key === "Enter" && ev.target.matches && ev.target.matches("tr.clickable")) { ev.preventDefault(); ev.target.click(); }
  if (ev.key === "Enter" && ev.target.id === "replay-input") { const v = ev.target.value.trim(); if (v) runReplay(v); }
});
window.addEventListener("hashchange", route);
/* Closing or reloading the page ends the session: record it while the token is still known. */
window.addEventListener("pagehide", () => { if (SESSION.signedIn()) recordSignout(SESSION.token(), "unload"); });

showSignin();
})();
