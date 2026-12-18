/* Bulletproof console kit, version 2.
 *
 * The security-critical parts shared by the Authz Broker and AgentXDR consoles: where the API token
 * lives, idle sign-out, how a request is sent, and HTML escaping. This file is copied byte for byte
 * into each product (source of truth: bulletproof-authz-broker, src/aab/console/kit.js); a test in each
 * repo pins its SHA-256, so a copy edited on one side fails that repo's tests. Change it in the broker
 * first, then copy it and update both pins.
 *
 * Rules it keeps:
 * - The token is held in one variable inside this closure: never in localStorage, sessionStorage, a
 *   cookie or the URL. Reloading the page signs you out.
 * - Requests send the token only in the Authorization header, never follow a redirect, and are
 *   never cached. By default they carry no ambient credentials (credentials "omit").
 * - A deployment behind a front door can say two things in the page's meta tags, which the node
 *   fills in when it serves index.html (never anything a request can set):
 *     bp-console-base         a path prefix ("/authz"): every request goes to prefix + path,
 *                             still same-origin only. Empty or malformed means no prefix.
 *     bp-console-credentials  "same-origin": requests also carry this origin's own cookies, so a
 *                             front door that signs people in with a cookie and asks for it on
 *                             every path it relays lets them through. Anything else means "omit".
 *                             Never "include": no cookie is ever sent to another origin.
 *   Why "same-origin" keeps CSRF closed: the node never reads a cookie, and every API call still
 *   needs the bearer token in the Authorization header, which this closure holds and which no
 *   other page can make a browser attach. The cookie only answers the front door's question
 *   ("is a person signed in here?"); it adds a gate, it grants nothing at the node. What another
 *   site can make a browser send with that cookie it could already send before; this setting
 *   changes only what THIS page's own requests carry. The node still refuses cross-site writes
 *   (Sec-Fetch-Site / Origin), and the front door keeps its own cookie's defences (SameSite,
 *   Origin checks).
 * - Only a person's own input (pointer, key, wheel, touch) counts as activity. Background polling
 *   does not keep an idle session alive, and input that arrives after the limit has passed (after
 *   sleep, or while the tab was frozen and the timer could not run) ends the session instead of
 *   extending it.
 * - Idle sign-out is in the browser only: it forgets the token, it does not revoke it.
 */
(() => {
"use strict";

const VERSION = "2";
const ACTIVITY = ["pointerdown", "keydown", "wheel", "touchstart"];
const WAKE = ["visibilitychange", "pageshow", "focus"];
const CHECK_EVERY_MS = 15000;
const DEFAULT_IDLE_S = 900;

const ESCAPES = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ESCAPES[c]);

class NetworkError extends Error {
  constructor() { super("network"); this.kind = "network"; }
}

/* One signed-in session. onIdle(token) is called once when the idle limit passes; the session has
 * already forgotten the token by then, and the token is handed over only so the console can record
 * the sign-out at the node. */
function createSession({ onIdle } = {}) {
  let token = null;
  let idleMs = 0;
  let last = 0;
  let timer = null;
  const expired = () => token !== null && idleMs > 0 && Date.now() - last >= idleMs;
  const check = () => {
    if (!expired()) return;
    const was = token;
    end();
    if (onIdle) onIdle(was);
  };
  /* Input after the limit ends the session; it never revives it. */
  const touch = () => { if (expired()) check(); else last = Date.now(); };
  const stopWatching = () => {
    if (timer !== null) { clearInterval(timer); timer = null; }
    ACTIVITY.forEach((ev) => window.removeEventListener(ev, touch, true));
    WAKE.forEach((ev) => window.removeEventListener(ev, check, true));
  };
  const end = () => { token = null; stopWatching(); };
  return Object.freeze({
    token: () => token,
    signedIn: () => token !== null,
    /* Hold the token while the node is asked who it belongs to; no idle clock yet. */
    hold(t) { stopWatching(); token = t || null; },
    /* Start the idle clock with the node's limit in seconds. Exactly 0 turns idle sign-out off;
     * a missing or malformed value falls back to the default rather than to off. */
    start(idleSeconds) {
      stopWatching();
      const n = Number(idleSeconds);
      idleMs = (idleSeconds === 0 ? 0 : Number.isFinite(n) && n > 0 ? n : DEFAULT_IDLE_S) * 1000;
      last = Date.now();
      if (token !== null && idleMs > 0) {
        ACTIVITY.forEach((ev) => window.addEventListener(ev, touch, { capture: true, passive: true }));
        WAKE.forEach((ev) => window.addEventListener(ev, check, { capture: true, passive: true }));
        timer = setInterval(check, CHECK_EVERY_MS);
      }
    },
    end,
    remainingMs: () => (token === null || idleMs <= 0 ? null : Math.max(0, idleMs - (Date.now() - last)))
  });
}

/* The page's own meta tag, or "" (no document, as in a test harness, or no such tag). */
function meta(name) {
  const doc = window.document;
  const el = doc && typeof doc.querySelector === "function" ? doc.querySelector(`meta[name="${name}"]`) : null;
  return el ? String(el.getAttribute("content") || "") : "";
}
/* "" or "/seg[/seg...]": URL-safe segments not starting with "." (so never "." or ".."), no trailing
 * slash; the node checks the same rule (aab/server.py parse_base_path). Anything else: "". */
const BASE_RE = /^(\/[A-Za-z0-9_~-][A-Za-z0-9._~-]{0,63})*$/;
const BASE = (() => { const b = meta("bp-console-base"); return b.length <= 256 && BASE_RE.test(b) ? b : ""; })();
const CREDENTIALS = meta("bp-console-credentials") === "same-origin" ? "same-origin" : "omit";

/* Send one request to this node (under the page's base path, if any). Returns the Response for any
 * HTTP status; throws NetworkError only when the node cannot be reached. token may be null (public
 * routes such as /health). */
async function send(method, path, { token = null, query = null, body, accept = "application/json", keepalive = false } = {}) {
  if (typeof path !== "string" || !path.startsWith("/") || path.startsWith("//") || new URL(path, window.location.origin).origin !== window.location.origin) {
    throw new TypeError("same-origin path only");
  }
  const url = BASE + path + (query ? "?" + new URLSearchParams(query).toString() : "");
  if (new URL(url, window.location.origin).origin !== window.location.origin) throw new TypeError("same-origin path only");
  const headers = { Accept: accept };
  if (token) headers.Authorization = "Bearer " + token;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  try {
    return await fetch(url, {
      method, headers, body: body !== undefined ? JSON.stringify(body) : undefined,
      cache: "no-store", credentials: CREDENTIALS, redirect: "error", referrerPolicy: "no-referrer", keepalive
    });
  } catch (_e) {
    throw new NetworkError();
  }
}

window.BulletproofConsoleKit = Object.freeze({ VERSION, BASE, CREDENTIALS, esc, createSession, send, NetworkError });
})();
