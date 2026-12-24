/*
 * ZNAS Web Proxy (PLANS/plan-web-proxy-acme.md): web addresses with automatic
 * certificates, access groups, proxy users. Pages: wp-hosts, wp-access,
 * wp-certs (wp-report: access report).
 *
 * Loaded after index.html's inline script; uses its globals (showPage,
 * showToast, esc, currentUser, znasIcon). Styles: sdn.css (fw-*) + a few wp-*
 * rules injected below. No browser popups, no raw <select>.
 */
(function () {
  'use strict';

  const PAGES = {
    'wp-hosts':  { title: 'Web addresses' },
    'wp-access': { title: 'Access & users' },
    'wp-certs':  { title: 'Domains & certificates' },
  };
  const registered = {}; // pages implemented in other files (webproxy-report.js)
  window.wpRegisterPage = (name, impl) => { registered[name] = impl; PAGES[name] = { title: impl.title || name }; };

  let status = null;   // GET /api/webproxy/status
  let targets = null;  // GET /api/webproxy/targets
  let countries = null;
  let page = 'wp-hosts';
  let pollTimer = null;

  // ── helpers ────────────────────────────────────────────────────────────
  const E = s => (typeof window.esc === 'function' ? window.esc(s) : String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'));
  const icon = (n, size) => (typeof window.znasIcon === 'function' ? window.znasIcon(n, { size: size || 14 }) : '');
  const me = () => (typeof currentUser !== 'undefined' ? currentUser : null);
  const isAdmin = () => !!me() && me().role === 'admin';
  const toast = (m, t) => (typeof window.showToast === 'function' ? window.showToast(m, t) : null);
  const cfg = () => (status && status.config) || { domains: [], hosts: [], groups: [], users: [], settings: {}, acme: {} };

  async function api(method, url, body) {
    const opt = { method, headers: {}, credentials: 'same-origin' };
    if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
    let res;
    try { res = await fetch(url, opt); } catch (e) { return { ok: false, status: 0, data: { error: 'The server is not reachable' } }; }
    let data = null;
    try { data = await res.json(); } catch (_) {}
    return { ok: res.ok, status: res.status, data };
  }
  const errText = r => (r && r.data && r.data.error) || 'Request failed';

  // ── HTTP status codes: hover a code for what it means ──────────────────
  // [short, longer explanation]. Unknown codes fall back to their class.
  const HTTP_CODES = {
    100: ['Continue', 'The server got the start of the request and the browser may send the rest (usually a large upload).'],
    101: ['Switching protocols', 'The connection was upgraded, typically to a WebSocket for live updates. This is normal for apps with live views.'],
    200: ['OK', 'The request worked and the page or file was sent.'],
    201: ['Created', 'The request worked and something new was created on the app (an upload, a new record…).'],
    204: ['No content', 'The request worked; the app had nothing to send back. Common for background saves and API calls.'],
    206: ['Partial content', 'Only part of a file was sent, as the browser asked. Normal for video streaming and resumed downloads.'],
    301: ['Moved permanently', 'The address has moved for good and the browser was sent to the new one. Browsers remember this redirect.'],
    302: ['Found (redirect)', 'The browser was sent to another address for now — often to a sign-in page or after a form is submitted.'],
    303: ['See other (redirect)', 'After an action (like a form or sign-in), the browser was sent to another page to view the result.'],
    304: ['Not modified', 'The browser already had the latest copy in its cache, so nothing was sent again. Normal and saves bandwidth.'],
    307: ['Temporary redirect', 'The browser was sent to another address for now, keeping the same kind of request.'],
    308: ['Permanent redirect', 'The address has moved for good, keeping the same kind of request. Used by the proxy to send http:// visitors to https://.'],
    400: ['Bad request', 'The request was malformed and the server refused it. Often a scanner or bot sending junk, sometimes a broken client or an oversized cookie.'],
    401: ['Sign-in required', 'The page needs a user name and password (or a token) and none, or a wrong one, was given. Seeing a few is normal: browsers ask first, then send the password.'],
    403: ['Forbidden', 'The visitor was recognised but is not allowed here — blocked by an access rule, a group, or the app itself.'],
    404: ['Not found', 'The page or file does not exist at this address. A few are normal (old links, favicons); many in a row usually mean a bot probing for weaknesses.'],
    405: ['Method not allowed', 'The address exists but does not accept this kind of request (for example a POST where only GET is allowed).'],
    406: ['Not acceptable', 'The app cannot send the content in a format the browser said it accepts.'],
    408: ['Request timeout', 'The visitor took too long to send the request, so the server gave up waiting. Often a slow or dropped connection.'],
    409: ['Conflict', 'The request clashes with the current state in the app (for example editing something that changed meanwhile).'],
    410: ['Gone', 'The page used to exist but was removed on purpose and will not come back.'],
    411: ['Length required', 'The request did not say how big its body was and the server needs to know. See the “Disable chunked transfer” option if an app needs it.'],
    413: ['Too large', 'The upload or request body is bigger than allowed. Raise the upload limit in the web address’s Advanced settings if it is a real upload.'],
    414: ['Address too long', 'The URL is longer than the server accepts. Usually a bot or a broken link.'],
    415: ['Unsupported type', 'The app does not accept the kind of data that was sent.'],
    416: ['Range not satisfiable', 'The browser asked for a part of a file that does not exist (for example resuming past the end).'],
    418: ['I’m a teapot', 'A joke code some apps use to brush off unwanted requests.'],
    421: ['Misdirected request', 'The request reached a server that does not serve that name. Can happen when a browser reuses one connection for two addresses.'],
    422: ['Unprocessable', 'The request was well formed but the app rejected its content (a form value failed a check).'],
    425: ['Too early', 'The server refused to process a request that might be replayed.'],
    426: ['Upgrade required', 'The app wants the client to switch to another protocol.'],
    428: ['Precondition required', 'The app wants the request to be conditional, to avoid overwriting someone else’s change.'],
    429: ['Too many requests', 'The visitor sent requests too fast and was slowed down by a rate limit.'],
    431: ['Headers too large', 'The request headers (often cookies) are too big. Clearing the site’s cookies in the browser usually fixes it.'],
    444: ['Connection closed', 'The proxy closed the connection without answering — what it does for unknown names and blocked visitors, to give scanners nothing.'],
    451: ['Unavailable for legal reasons', 'The content is blocked for legal reasons.'],
    494: ['Header too large', 'nginx refused the request because a header line was too long.'],
    495: ['Client certificate error', 'The visitor’s client certificate could not be verified.'],
    496: ['Client certificate missing', 'A client certificate was required and none was sent.'],
    497: ['HTTP to HTTPS port', 'A plain http:// request was sent to the HTTPS port.'],
    499: ['Visitor left', 'The visitor closed the connection before the answer was ready — they navigated away, cancelled, or the app was too slow for their patience.'],
    500: ['Server error', 'The app crashed or hit a bug while handling the request. Look at the app’s own logs.'],
    501: ['Not implemented', 'The app does not support this kind of request.'],
    502: ['Bad gateway', 'The proxy could not get a valid answer from the app: it is stopped, crashed, restarting, or the target address or port is wrong.'],
    503: ['Unavailable', 'The app (or the proxy) is temporarily unable to serve — starting up, in maintenance, or overloaded. Waiting for a certificate also shows this.'],
    504: ['Gateway timeout', 'The app took too long to answer and the proxy gave up. The app may be overloaded or stuck; long tasks may need a longer timeout.'],
    505: ['HTTP version not supported', 'The app refused the HTTP version used. The “Force HTTP/1.1” option can help with old apps.'],
    507: ['Out of storage', 'The app could not save because its storage is full.'],
    508: ['Loop detected', 'The app detected an endless loop while handling the request.'],
    511: ['Network sign-in required', 'A network (like a hotel Wi-Fi portal) wants the visitor to sign in first.'],
  };
  const HTTP_CLASS = {
    1: ['Informational', 'An interim answer; the real one follows.'],
    2: ['Success', 'The request worked.'],
    3: ['Redirect', 'The browser was sent elsewhere or told to use its cached copy.'],
    4: ['Visitor-side error', 'The request was refused or could not be served because of something about the request or the visitor (missing page, no permission, bad input).'],
    5: ['Server-side error', 'The app or the proxy failed to answer properly. Check that the app is running and look at its logs.'],
  };
  function httpInfo(code) {
    const n = Number(code);
    return HTTP_CODES[n] || HTTP_CLASS[Math.floor(n / 100)] || null;
  }
  // httpCode renders a status code that explains itself on hover.
  function httpCode(code, style) {
    if (code == null || code === '' || !Number(code)) return E(code == null ? '' : code);
    return `<span class="wp-http" data-http="${Number(code)}"${style ? ` style="${style}"` : ''}>${Number(code)}</span>`;
  }
  window.wpHttpCode = httpCode;
  let httpPop = null, httpAnchor = null;
  function httpPopHide() { if (httpPop) httpPop.style.display = 'none'; httpAnchor = null; }
  function httpPopShow(t) {
    httpAnchor = t;
    const n = Number(t.dataset.http), info = httpInfo(n);
    if (!info) return;
    if (!httpPop) { httpPop = document.createElement('div'); httpPop.className = 'wp-http-pop'; document.body.appendChild(httpPop); }
    const cls = n >= 500 ? 'e5' : n >= 400 ? 'e4' : n >= 300 ? 'r3' : 'ok';
    httpPop.innerHTML = `<div class="wp-http-h"><span class="wp-http-n ${cls}">${n}</span>${E(info[0])}</div><div class="wp-http-d">${E(info[1])}</div>`;
    httpPop.style.display = 'block';
    const r = t.getBoundingClientRect(), pw = httpPop.offsetWidth, ph = httpPop.offsetHeight;
    let x = Math.min(Math.max(8, r.left), window.innerWidth - pw - 8);
    let y = r.bottom + 6;
    if (y + ph > window.innerHeight - 8) y = Math.max(8, r.top - ph - 6);
    httpPop.style.left = x + 'px'; httpPop.style.top = y + 'px';
  }
  document.addEventListener('mouseover', e => {
    const t = e.target && e.target.closest ? e.target.closest('.wp-http') : null;
    if (t) httpPopShow(t); else httpPopHide();
  });
  // A scroll moves the popup with its code, or closes it once the mouse left.
  document.addEventListener('scroll', () => {
    if (!httpAnchor) return;
    if (httpAnchor.isConnected && httpAnchor.matches(':hover')) httpPopShow(httpAnchor); else httpPopHide();
  }, true);
  document.addEventListener('click', httpPopHide, true);

  function fmtDate(iso) {
    if (!iso || iso.startsWith('0001')) return '';
    const d = new Date(iso);
    return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
  }
  function daysLeft(iso) {
    if (!iso || iso.startsWith('0001')) return null;
    return Math.floor((new Date(iso) - Date.now()) / 86400000);
  }

  // Styles specific to these pages (layout bits sdn.css has no class for).
  const css = document.createElement('style');
  css.textContent = `
  .wp-row-addr { font-weight: 600; color: var(--text); }
  .wp-row-addr a { color: inherit; text-decoration: none; }
  .wp-row-addr a:hover { text-decoration: underline; }
  .wp-sub { color: var(--text-3); font-size: 11.5px; }
  .wp-dot { width: 9px; height: 9px; border-radius: 50%; display: inline-block; flex: none; }
  .wp-dot.ok { background: var(--fw-allow, #30d158); box-shadow: 0 0 6px var(--fw-allow, #30d158); }
  .wp-dot.warn { background: #ff9f0a; }
  .wp-dot.bad { background: #ff453a; }
  .wp-dot.off { background: var(--text-3); }
  .wp-strip { display: flex; gap: 10px; flex-wrap: wrap; }
  .wp-strip .fw-card { flex: 1 1 200px; padding: 10px 14px; }
  .wp-k { font-size: 10.5px; text-transform: uppercase; letter-spacing: .06em; color: var(--text-3); }
  .wp-v { font-size: 14px; font-weight: 600; margin-top: 3px; display: flex; align-items: center; gap: 7px; }
  .wp-steps { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 10px; }
  .wp-step { border: 1px solid var(--border); border-radius: 12px; padding: 12px 14px; background: var(--surface); }
  .wp-step.done { opacity: .65; }
  .wp-step .wp-n { width: 22px; height: 22px; border-radius: 50%; background: var(--surface2); display: inline-flex; align-items: center; justify-content: center; font-size: 12px; font-weight: 700; margin-right: 6px; }
  .wp-step.done .wp-n { background: rgba(48,209,88,.3); }
  .wp-addr-in { display: flex; align-items: stretch; gap: 0; }
  .wp-addr-in input { border-top-right-radius: 0 !important; border-bottom-right-radius: 0 !important; flex: 1; min-width: 80px; }
  .wp-addr-in #wp-dom, .wp-addr-in #wp-dom .fw-picker { display: flex; }
  .wp-addr-in .fw-picker-btn { border-top-left-radius: 0; border-bottom-left-radius: 0; height: auto; align-self: stretch; }
  .wp-dot-sep { padding: 0 6px; display: flex; align-items: center; color: var(--text-3); background: var(--bg); border: 1px solid var(--border); border-left: 0; border-right: 0; }
  /* Dialogs: one field style (inputs look like the pickers next to them),
     room between sections, and a clear green for switches that are on. */
  .wp-modal input[type=text], .wp-modal input[type=email], .wp-modal input[type=password], .wp-modal input[type=number], .wp-modal textarea {
    background: var(--bg); border-radius: 9px; padding: 8px 10px; font-size: 13px; line-height: 1.35; }
  .wp-modal textarea { font-size: 11px; }
  .wp-modal .modal-body .fw-field, .wp-modal .modal-body .fw-row2 { margin-bottom: 18px; }
  .wp-modal .modal-body .fw-row2 > .fw-field { margin-bottom: 0; }
  .wp-modal .fw-field .fw-btn { margin-top: 8px; }
  .wp-modal .fw-field > div[style*="display:flex"] .fw-btn, .wp-modal .fw-field > div[style*="display: flex"] .fw-btn { margin-top: 0; }
  .wp-modal .fw-field[style*="display:flex"] label, .wp-modal label:has(> input[type=checkbox]) {
    text-transform: none; letter-spacing: 0; font-size: 13px; color: var(--text); }
  .wp-modal .wp-adv { margin-top: 18px; padding-top: 14px; }
  .wp-modal .fw-field[style*="display:flex"] .fw-lab { margin-bottom: 0; }
  .wp-modal .wp-testrow { margin-top: -8px; }
  .wp-set-row .fw-lab { margin-bottom: 0; }
  .wp-modal .wp-hint { margin-top: 8px; }
  .wp-modal .fw-toggle.on, .wp-set-row .fw-toggle.on { background: #30d158; border-color: #30d158; }
  @media (max-width: 700px) { .wp-modal input[type=text], .wp-modal input[type=email], .wp-modal input[type=password], .wp-modal input[type=number] { font-size: 16px; } }
  .wp-hint { font-size: 12px; margin-top: 6px; color: var(--text-3); display: flex; gap: 6px; align-items: center; }
  .wp-hint.ok { color: var(--fw-allow, #30d158); } .wp-hint.bad { color: #ff453a; }
  .wp-http { cursor: help; text-decoration: underline dotted; text-underline-offset: 3px; }
  .wp-http-pop { position: fixed; z-index: 100000; display: none; max-width: 320px; padding: 10px 12px; border-radius: 10px;
    background: var(--surface, var(--bg-2, #1c1c1e)); color: var(--text-1, inherit); border: 1px solid var(--border, rgba(127,127,127,.3));
    box-shadow: 0 8px 28px rgba(0,0,0,.28); pointer-events: none; font-size: 12px; line-height: 1.45; }
  .wp-http-h { display: flex; align-items: center; gap: 8px; font-weight: 600; font-size: 13px; margin-bottom: 4px; }
  .wp-http-n { font-variant-numeric: tabular-nums; padding: 1px 7px; border-radius: 6px; font-size: 12px; color: #fff; background: #30d158; }
  .wp-http-n.r3 { background: #0a84ff; } .wp-http-n.e4 { background: #ff9f0a; } .wp-http-n.e5 { background: #ff453a; }
  .wp-http-d { color: var(--text-2, inherit); opacity: .9; }
  .wp-adv { border-top: 1px solid var(--border); margin-top: 6px; padding-top: 10px; }
  .wp-adv > summary { cursor: pointer; color: var(--text-2); font-size: 13px; margin-bottom: 8px; }
  .wp-job { font-family: "SF Mono", ui-monospace, Menlo, monospace; font-size: 12px; max-height: 260px; overflow: auto; background: var(--surface2); border-radius: 9px; padding: 10px 12px; }
  .wp-job div { padding: 1px 0; }
  .wp-entries { display: flex; flex-direction: column; gap: 6px; }
  .wp-entry { display: grid; grid-template-columns: 22px 20px auto 150px minmax(150px,1fr) minmax(110px,.8fr) 28px; gap: 8px; align-items: center; padding: 6px 8px; border: 1px solid var(--border); border-radius: 10px; background: var(--surface); }
  .wp-entry.dragging { opacity: .85; box-shadow: 0 6px 20px rgba(0,0,0,.25); position: relative; z-index: 5; }
  .wp-entry.hit { border-color: var(--accent-2, #0a84ff); box-shadow: 0 0 0 2px rgba(10,132,255,.25); }
  .wp-entry .wp-handle { cursor: grab; color: var(--text-3); display: flex; align-items: center; justify-content: center; touch-action: none; height: 28px; }
  .wp-entry .wp-handle:active { cursor: grabbing; }
  .wp-entry .wp-num { font-size: 11.5px; color: var(--text-3); text-align: center; font-weight: 600; }
  .wp-entry.rest { background: var(--surface2); border-style: dashed; grid-template-columns: 22px 20px 1fr; color: var(--text-3); font-size: 12.5px; }
  .fw-seg button.act-allow.on { color: #1f9d55; } .fw-seg button.act-auth.on { color: #0a66d6; } .fw-seg button.act-form.on { color: #9b3fd4; } .fw-seg button.act-deny.on { color: #e5484d; }
  .wp-chain { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; }
  .wp-then { color: var(--text-3); font-size: 12px; }
  .wp-act { display: inline-flex; align-items: center; gap: 4px; border-radius: 6px; padding: 1px 7px; font-size: 11.5px; }
  .wp-act.allow { background: rgba(48,209,88,.14); color: #1f9d55; }
  .wp-act.auth { background: rgba(10,132,255,.13); color: #0a84ff; }
  .wp-act.deny { background: rgba(255,69,58,.13); color: #e5484d; }
  .wp-act.form { background: rgba(191,90,242,.14); color: #bf5af2; }
  .wp-res { display: inline-flex; align-items: center; gap: 4px; border-radius: 6px; padding: 1px 7px; font-size: 11.5px; white-space: nowrap; }
  .wp-res.ok { background: rgba(48,209,88,.14); color: #1f9d55; } .wp-res.bad { background: rgba(255,69,58,.13); color: #e5484d; }
  .wp-res.warn { background: rgba(255,159,10,.16); color: #d68000; } .wp-res.info { background: var(--surface2); color: var(--text-3); }
  .wp-act.rest { background: var(--surface2); color: var(--text-3); }
  .wp-entry .fw-seg { flex-wrap: nowrap; }
  #wp-iport-in { padding: 6px 8px; height: auto; }
  .wp-matrix td, .wp-matrix th { text-align: center; }
  .wp-matrix td:first-child, .wp-matrix th:first-child { text-align: left; }
  .wp-pill { display: inline-flex; align-items: center; gap: 5px; border-radius: 20px; padding: 2px 9px; font-size: 11.5px; background: var(--surface2); color: var(--text-2); }
  .wp-pill.all { background: rgba(255,159,10,.16); color: #ff9f0a; }
  .wp-pill.home { background: rgba(48,209,88,.14); color: var(--fw-allow, #30d158); }
  .wp-ctl { display: flex; align-items: center; gap: 8px; margin-bottom: 10px; }
  .wp-run { display: inline-flex; align-items: center; gap: 7px; border-radius: 20px; padding: 5px 10px 5px 12px; font-size: 12.5px; font-weight: 600; cursor: pointer; border: 1px solid transparent; background: var(--surface2); color: var(--text-2); white-space: nowrap; }
  .wp-run.ok { background: rgba(48,209,88,.14); color: var(--fw-allow, #30d158); border-color: rgba(48,209,88,.35); }
  .wp-run.warn { background: rgba(255,159,10,.15); color: #ff9f0a; border-color: rgba(255,159,10,.4); }
  .wp-run.bad { background: rgba(255,69,58,.13); color: #ff453a; border-color: rgba(255,69,58,.35); }
  .wp-run:disabled { cursor: default; }
  .wp-run.wp-state { padding: 3px 8px 3px 11px; font-size: 12px; gap: 4px; margin-right: 6px; vertical-align: middle; }
  .wp-run.wp-state:not(.ok) { background: var(--surface2); color: var(--text-3); border-color: var(--border); }
  .wp-run .fw-caret { display: inline-flex; opacity: .8; }
  .wp-set-row { display: flex; align-items: center; gap: 10px; padding: 10px 0; border-bottom: 1px solid var(--border); }
  .wp-set-row:last-child { border-bottom: 0; }
  .wp-set-row .wp-set-t { flex: 1; min-width: 0; }
  @media (max-width: 760px) { .wp-entry { grid-template-columns: 22px 20px 1fr 28px; } .wp-entry .wk, .wp-entry .wv, .wp-entry .wl { grid-column: 3 / 5; } .wp-entry .ws { grid-column: 3; } .wp-hide-sm { display: none; } }
  `;
  document.head.appendChild(css);

  // "i" popovers: same look as the Firewall's (fw-info), own registry.
  const INFO = new Map();
  let pop = null, popBtn = null;
  function info(title, html) {
    const id = 'wpi' + INFO.size;
    INFO.set(id, { title, html });
    return `<button type="button" class="fw-info wp-info" data-wpinfo="${id}" aria-label="About: ${E(title)}"></button>`;
  }
  const lab = (text, title, html) => `<div class="fw-lab"><label>${text}</label>${info(title, html)}</div>`;
  function closeInfo() { if (pop) pop.remove(); if (popBtn) popBtn.classList.remove('open'); pop = popBtn = null; }
  document.addEventListener('click', e => {
    const b = e.target.closest && e.target.closest('.wp-info');
    if (b) {
      e.preventDefault();
      if (popBtn === b) { closeInfo(); return; }
      closeInfo();
      const it = INFO.get(b.dataset.wpinfo);
      if (!it) return;
      popBtn = b; b.classList.add('open');
      pop = document.createElement('div');
      pop.className = 'fw-infopop'; pop.setAttribute('role', 'dialog');
      pop.innerHTML = `<div class="fw-infopop-h">${icon('info', 14)}<span>${E(it.title)}</span></div><div class="fw-infopop-b">${it.html}</div>`;
      document.body.appendChild(pop);
      const r = b.getBoundingClientRect(), w = Math.min(340, window.innerWidth - 24);
      pop.style.width = w + 'px';
      const h = pop.offsetHeight;
      let top = r.bottom + 8;
      if (top + h > window.innerHeight - 12 && r.top - h - 8 > 12) top = r.top - h - 8;
      pop.style.left = Math.min(Math.max(12, r.left + r.width / 2 - w / 2), window.innerWidth - w - 12) + 'px';
      pop.style.top = Math.max(12, top) + 'px';
      return;
    }
    if (pop && !pop.contains(e.target)) closeInfo();
  }, true);
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && pop) { e.preventDefault(); closeInfo(); } }, true);

  function modal({ title, body, buttons, width }) {
    const bg = document.createElement('div');
    bg.className = 'modal-backdrop';
    bg.innerHTML = `<div class="modal wp-modal" style="max-width:${width || 560}px;width:100%;">
      <div class="modal-header"><h3>${E(title)}</h3><button class="modal-close">${icon('x', 16)}</button></div>
      <div class="modal-body"></div><div class="modal-footer"></div></div>`;
    const bodyEl = bg.querySelector('.modal-body');
    if (typeof body === 'string') bodyEl.innerHTML = body; else if (body) bodyEl.appendChild(body);
    const close = () => { closeInfo(); bg.remove(); };
    bg.addEventListener('click', e => { if (e.target === bg) close(); });
    bg.querySelector('.modal-close').onclick = close;
    const foot = bg.querySelector('.modal-footer');
    (buttons || []).forEach(b => {
      const btn = document.createElement('button');
      btn.className = 'btn ' + (b.cls || 'btn-ghost');
      btn.textContent = b.label;
      btn.onclick = () => (b.onClick ? b.onClick(close, btn) : close());
      foot.appendChild(btn);
    });
    document.body.appendChild(bg);
    return { el: bg, body: bodyEl, close, foot };
  }

  function confirmBox(title, html, okLabel, onOk, danger) {
    modal({ title, body: `<div style="font-size:13.5px;line-height:1.5">${html}</div>`, width: 460, buttons: [
      { label: 'Cancel' },
      { label: okLabel, cls: danger ? 'btn-danger' : 'btn-primary', onClick: (close) => { close(); onOk(); } },
    ] });
  }

  // Button + popover picker. options: [{value,label,section,hint}]
  function picker(el, options, value, onChange, opts) {
    opts = opts || {};
    const render = () => {
      const cur = options.find(o => o.value === value);
      el.innerHTML = `<div class="fw-picker" style="width:100%"><button type="button" class="fw-picker-btn" style="width:100%;justify-content:space-between">
        <span style="overflow:hidden;text-overflow:ellipsis">${E(cur ? cur.label : (opts.placeholder || 'Choose…'))}</span><span class="fw-caret">${icon('chevron-down', 13)}</span></button></div>`;
      el.querySelector('button').onclick = e => { e.stopPropagation(); open(); };
    };
    const open = () => {
      document.querySelectorAll('.fw-picker-pop').forEach(p => p.remove());
      const p = document.createElement('div');
      p.className = 'fw-picker-pop';
      const searchable = options.length > 8 || opts.search;
      p.innerHTML = (searchable ? '<input type="text" placeholder="Search…">' : '') + '<div class="fw-picker-list"></div>';
      document.body.appendChild(p);
      const r = el.querySelector('.fw-picker-btn').getBoundingClientRect();
      const below = window.innerHeight - r.bottom - 12, above = r.top - 12, up = below < 220 && above > below;
      Object.assign(p.style, { position: 'fixed', left: r.left + 'px', width: Math.max(r.width, opts.width || 220) + 'px',
        top: up ? 'auto' : (r.bottom + 4) + 'px', bottom: up ? (window.innerHeight - r.top + 4) + 'px' : 'auto',
        maxHeight: Math.max(160, Math.min(380, up ? above : below)) + 'px', zIndex: 3000, display: 'flex', flexDirection: 'column' });
      const list = p.querySelector('.fw-picker-list');
      list.style.overflow = 'auto';
      const draw = q => {
        q = (q || '').toLowerCase();
        let sec = null, html = '';
        options.filter(o => !q || o.label.toLowerCase().includes(q) || (o.hint || '').toLowerCase().includes(q)).forEach((o, i) => {
          if (o.section && o.section !== sec) { sec = o.section; html += `<div class="fw-picker-sec">${E(sec)}</div>`; }
          html += `<div class="fw-picker-opt${o.value === value ? ' on' : ''}" data-i="${options.indexOf(o)}">${E(o.label)}${o.hint ? `<span class="wp-sub" style="margin-left:8px">${E(o.hint)}</span>` : ''}</div>`;
        });
        list.innerHTML = html || '<div class="fw-empty" style="padding:12px">Nothing matches</div>';
        list.querySelectorAll('.fw-picker-opt').forEach(d => d.onclick = ev => {
          ev.stopPropagation();
          const o = options[+d.dataset.i];
          p.remove(); value = o.value; render(); onChange(o.value, o);
        });
      };
      draw('');
      const inp = p.querySelector('input');
      if (inp) { inp.oninput = () => draw(inp.value); setTimeout(() => inp.focus(), 0); }
      setTimeout(() => document.addEventListener('click', function off(ev) {
        if (!p.contains(ev.target)) { p.remove(); document.removeEventListener('click', off, true); }
      }, true), 0);
    };
    render();
    return { set(v) { value = v; render(); }, get() { return value; }, setOptions(o) { options = o; render(); } };
  }

  function seg(el, options, value, onChange) {
    const render = () => {
      el.innerHTML = `<div class="fw-seg">${options.map(o => `<button type="button" data-v="${E(o.value)}" class="${o.value === value ? 'on' : ''}">${E(o.label)}</button>`).join('')}</div>`;
      el.querySelectorAll('button').forEach(b => b.onclick = () => { value = b.dataset.v; render(); onChange(value); });
    };
    render();
  }

  function toggle(el, on, onChange) {
    const render = () => {
      el.innerHTML = `<div class="fw-toggle${on ? ' on' : ''}" role="switch" aria-checked="${on}" tabindex="0"></div>`;
      const t = el.firstChild;
      t.onclick = () => { on = !on; render(); onChange(on); };
      t.onkeydown = e => { if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); t.onclick(); } };
    };
    render();
  }

  // ── Jobs: live progress in a modal, never a blocking spinner ───────────
  // runJob follows a server job in a progress window. Closing the window
  // does not stop following it: the job goes on in the background (an
  // Activity entry while it runs, a toast at the end) and onDone still runs,
  // so the result shows up without a page reload. opts.feature: an enable /
  // disable of the feature, also resumed after a browser reload.
  const FEATURE_JOB_KEY = 'znas_wp_feature_job';
  function runJob(jobId, title, onDone, opts) {
    opts = opts || {};
    let m = opts.headless ? null : modal({ title, width: 600, body: `<div class="wp-job"><div class="wp-sub">Starting…</div></div><div class="wp-jobres" style="margin-top:12px"></div>`,
      buttons: [{ label: 'Close' }] });
    const actId = 'wpjob-' + jobId;
    const shown = () => m && document.body.contains(m.el);
    const toBackground = () => {
      if (typeof window.addActiveJob === 'function') window.addActiveJob(actId, title + '…');
    };
    if (opts.feature) { try { localStorage.setItem(FEATURE_JOB_KEY, JSON.stringify({ id: jobId, title })); } catch (_) {} }
    if (m) {
      const origClose = m.close;
      m.el.querySelector('.modal-close').onclick = () => { origClose(); toBackground(); };
    } else toBackground();
    let sawWindow = !!m, fails = 0;
    const finish = j => {
      if (typeof window.removeActiveJob === 'function') window.removeActiveJob(actId);
      if (opts.feature) { try { localStorage.removeItem(FEATURE_JOB_KEY); } catch (_) {} }
      reload();
      if (typeof window.updateServiceNavDots === 'function') window.updateServiceNavDots(); // Live Alerts
      if (j && !shown()) {
        // Followed in the background: say how it ended.
        if (j.error) toast(title + ': ' + j.error, 'error');
        else if (!opts.feature) toast(title + ': done', 'success');
      }
      if (onDone) onDone(j || {});
    };
    const tick = async () => {
      if (sawWindow && !shown()) { sawWindow = false; toBackground(); } // closed some other way (Close button, Escape)
      const r = await api('GET', '/api/webproxy/jobs/' + encodeURIComponent(jobId));
      if (!r.ok) {
        // Job gone (the portal restarted): the state on the server is what counts.
        if (r.status === 404 || ++fails > 30) { finish(null); return; }
        setTimeout(tick, 2000); return;
      }
      fails = 0;
      const j = r.data;
      if (shown()) {
        const box = m.body.querySelector('.wp-job');
        box.innerHTML = (j.log || []).map(l => `<div>${icon('check', 11)} ${E(l)}</div>`).join('') || '<div class="wp-sub">Working…</div>';
        box.scrollTop = box.scrollHeight;
      }
      if (!j.done) { setTimeout(tick, shown() ? 1000 : 2000); return; }
      if (shown()) {
        let html = j.error
          ? `<div class="wp-hint bad" style="align-items:flex-start">${icon('x-circle', 14)}<span>${E(j.error)}</span></div>`
          : `<div class="wp-hint ok">${icon('check-circle', 14)}Done.</div>`;
        (j.warnings || []).forEach(w => { html += `<div class="wp-hint" style="align-items:flex-start">${icon('alert-triangle', 13)}<span>${E(w)}</span></div>`; });
        m.body.querySelector('.wp-jobres').innerHTML = html;
      }
      finish(j);
    };
    tick();
  }
  // A feature job still running when the page was reloaded: follow it again.
  function resumeFeatureJob() {
    let p = null;
    try { p = JSON.parse(localStorage.getItem(FEATURE_JOB_KEY) || 'null'); } catch (_) {}
    if (!p || !p.id) return;
    runJob(p.id, p.title || 'Web Proxy', async j => {
      const on = await wpRefreshFeature();
      if (j && !j.error && on) toast('Web Proxy enabled: find it in Virtual Infra → Web Proxy', 'success');
    }, { headless: true, feature: true });
  }

  window.wpRunJob = runJob; // Settings → Security (portal certificate) uses the same progress window

  async function postJob(method, url, body, title, onDone) {
    const r = await api(method, url, body);
    if (!r.ok) return r;
    if (r.data && r.data.job_id) runJob(r.data.job_id, title, onDone);
    return r;
  }

  // Validation errors come back with field paths: show each under its field.
  function showFieldErrors(root, r) {
    root.querySelectorAll('.fw-err').forEach(e => e.remove());
    const fields = (r.data && r.data.fields) || [];
    let shown = 0;
    fields.forEach(f => {
      const key = f.path.replace(/^(hosts|groups|users|domains)\[\d+\]\./, '');
      const el = root.querySelector(`[data-path="${CSS.escape(key)}"]`) || root.querySelector(`[data-path="${CSS.escape(key.split('.')[0])}"]`);
      if (el) { const d = document.createElement('div'); d.className = 'fw-err'; d.textContent = f.message; el.appendChild(d); shown++; }
    });
    if (!shown) {
      const d = document.createElement('div'); d.className = 'fw-err'; d.style.marginTop = '8px'; d.textContent = errText(r);
      root.appendChild(d);
    }
  }

  // ── Data ───────────────────────────────────────────────────────────────
  async function loadStatus() {
    const r = await api('GET', '/api/webproxy/status');
    if (r.ok) status = r.data;
    return r;
  }
  async function loadTargets() {
    const r = await api('GET', '/api/webproxy/targets');
    if (r.ok) targets = r.data || [];
  }
  async function loadCountries() {
    if (countries) return;
    // [["CA","Canada"], …] → [{code, name}]
    const r = await api('GET', '/api/webproxy/countries');
    countries = r.ok ? (r.data || []).map(x => Array.isArray(x) ? { code: x[0], name: x[1] } : x) : [];
  }
  async function reload() { await loadStatus(); render(); }

  // ── Optional feature: flag, sidebar section, Requisites row ────────────
  // Everything of the Web Proxy exists for the user only once the feature is
  // enabled in Requisites → Optional Features.
  async function wpRefreshFeature() {
    const r = await loadStatus();
    window._wpEnabled = !!(r.ok && status && status.config && status.config.enabled);
    if (typeof window._applyNetEventsVisibility === 'function') window._applyNetEventsVisibility();
    const nav = document.getElementById('nav-wp-section');
    if (nav) nav.style.display = window._wpEnabled ? '' : 'none';
    renderOptFeatRow(r.ok);
    return window._wpEnabled;
  }
  window.wpRefreshFeature = wpRefreshFeature;

  function renderOptFeatRow(ok) {
    const st = document.getElementById('wpfeat-status');
    const btn = document.getElementById('wpfeat-btn');
    const menu = document.getElementById('wpfeat-menu-wrap');
    if (!st || !btn) return;
    const showMenu = on => {
      if (typeof window._renderOptFeatMenu === 'function') window._renderOptFeatMenu('webproxy', on, false);
      if (menu) { menu.style.visibility = on ? 'visible' : 'hidden'; menu.style.pointerEvents = on ? '' : 'none'; }
    };
    if (!ok || !status) { st.textContent = 'Unavailable'; btn.style.display = 'none'; showMenu(false); return; }
    st.style.fontWeight = ''; st.style.color = 'var(--text-3)';
    if (window._wpEnabled) {
      const c = status.container || {};
      const running = c.exists && c.running && c.nginx_active;
      st.innerHTML = (running ? icon('check', 14) + ' Enabled' : icon('alert-triangle', 14) + ' Enabled — proxy not running');
      st.style.color = running ? '#30d158' : '#ff9f0a'; st.style.fontWeight = '600';
      btn.style.display = 'none';
      showMenu(isAdmin());
      return;
    }
    showMenu(false);
    btn.style.display = isAdmin() ? '' : 'none';
    btn.textContent = 'Enable';
    if (!status.virt_enabled) {
      st.textContent = 'Needs VMs & Containers';
      btn.disabled = true; btn.title = 'Enable VMs & Containers Support first: the Web Proxy runs in a container';
    } else {
      st.textContent = 'Not enabled';
      btn.disabled = false; btn.title = '';
    }
    btn.onclick = enableDialog;
  }

  window.wpOpenDisable = () => confirmBox('Disable the Web Proxy',
    'Every web address stops answering, the Web Proxy disappears from the menu and its container (znas-proxy) is deleted. Settings and certificates are kept' +
    (((status && status.config && status.config.settings) || {}).stats_dir ? ', and so are the access logs' : '; the access logs are not, because no pool was chosen for them') +
    '. Enabling it again creates a new container and restores everything else.',
    'Disable', async () => {
      const r = await api('POST', '/api/webproxy/disable');
      if (!r.ok) { toast(errText(r), 'error'); return; }
      runJob(r.data.job_id, 'Disabling the Web Proxy', () => wpRefreshFeature(), { feature: true });
    }, true);

  // ── Page plumbing ──────────────────────────────────────────────────────
  function ensurePages() {
    const anchor = document.getElementById('page-lxd-networks') || document.getElementById('page-dashboard');
    if (!anchor) return;
    Object.keys(PAGES).forEach(name => {
      if (document.getElementById('page-' + name)) return;
      const d = document.createElement('div');
      d.className = 'page hidden';
      d.id = 'page-' + name;
      d.innerHTML = '<div class="fw-page"></div>';
      anchor.parentNode.appendChild(d);
    });
  }
  window.wpIsPage = name => typeof name === 'string' && name.startsWith('wp-');
  window.wpOnShowPage = name => {
    if (!document.getElementById('page-' + name)) {
      ensurePages();
      if (document.getElementById('page-' + name)) { window.showPage(name); return; }
    }
    page = name;
    clearInterval(pollTimer); pollTimer = null;
    if (!window._wpEnabled) {
      // Reached by a stale link or bookmark: say where the feature is.
      const el = root();
      wpRefreshFeature().then(on => {
        if (on) { window.wpOnShowPage(name); return; }
        if (!el) return;
        el.innerHTML = `${topbar(PAGES[name].title)}<div class="fw-card"><div class="fw-card-h">${icon('globe', 16)}<span class="fw-name">The Web Proxy is not enabled</span></div>
          <p class="wp-sub" style="font-size:13px">Enable it in <b>Requisites → Optional Features</b> to give your apps web addresses with automatic HTTPS certificates and see who visits them.</p>
          ${isAdmin() ? `<button class="fw-btn fw-apply" id="wp-go-optfeat">${icon('settings', 13)}Open Optional Features</button>` : ''}</div>`;
        const b = el.querySelector('#wp-go-optfeat');
        if (b) b.onclick = () => { window.showPage('prereqs'); if (typeof window.switchPrereqTab === 'function') window.switchPrereqTab('optfeat'); };
      });
      return;
    }
    const reg = registered[name];
    if (reg) {
      reg.show(document.querySelector('#page-' + name + ' .fw-page'), { api, E, icon, info, lab, modal, picker, seg, toggle, toast, cfg, isAdmin });
      return;
    }
    render();
    Promise.all([loadStatus(), name === 'wp-hosts' ? loadTargets() : null, name === 'wp-access' ? loadCountries() : null]).then(render);
    // Certificates and running jobs change on their own: refresh quietly.
    pollTimer = setInterval(() => { if (page === name && !document.hidden && !document.querySelector('.modal-backdrop')) reload(); }, 15000);
  };
  window.wpPages = () => Object.keys(PAGES);
  document.addEventListener('DOMContentLoaded', ensurePages);
  ensurePages();
  wpRefreshFeature(); // sidebar section + Optional Features row
  resumeFeatureJob(); // an enable/disable still running when the page was reloaded
  // Enabled from another tab or by another admin: noticed when this page is
  // looked at again (cheap: only while the feature is off here).
  document.addEventListener('visibilitychange', () => { if (!document.hidden && !window._wpEnabled) wpRefreshFeature(); });

  function root() { const p = document.getElementById('page-' + page); return p && p.querySelector('.fw-page'); }

  function render() {
    const el = root();
    if (!el || registered[page]) return;
    if (!status) { el.innerHTML = `<div class="fw-topbar"><h2>${E(PAGES[page].title)}</h2></div><div class="fw-empty">Loading…</div>`; return; }
    if (page === 'wp-hosts') renderHosts(el);
    else if (page === 'wp-access') renderAccess(el);
    else if (page === 'wp-certs') renderCerts(el);
  }

  // ── Shared bits ────────────────────────────────────────────────────────
  function publicURL(h) {
    const d = (cfg().domains || []).filter(d => h.fqdn === d.name || h.fqdn.endsWith('.' + d.name)).sort((a, b) => b.name.length - a.name.length)[0];
    const port = d && d.public_https_port && d.public_https_port !== 443 ? ':' + d.public_https_port : '';
    return 'https://' + h.fqdn + port + '/';
  }
  function hostNeedsLogin(h) { const g = (cfg().groups || []).find(x => x.id === h.group); return !!(g && (g.entries || []).some(e => e.action === 'auth' || e.action === 'form')); }
  function hostLoginPage(h) { const g = (cfg().groups || []).find(x => x.id === h.group); return !!(g && (g.entries || []).some(e => e.action === 'form')); }
  function groupName(id) { const g = (cfg().groups || []).find(g => g.id === id); return g ? g.name : id; }
  function groupPill(id) {
    const cls = id === 'all' ? 'all' : id === 'home' ? 'home' : '';
    return `<span class="wp-pill ${cls}">${icon(id === 'all' ? 'globe' : id === 'home' ? 'lock' : 'shield', 11)}${E(groupName(id))}</span>`;
  }
  function certFor(fqdn) {
    return (status.certs || []).find(c => c.names.some(n => n === fqdn || (n.startsWith('*.') && fqdn.endsWith(n.slice(1)) && fqdn.slice(0, fqdn.length - n.length + 1).indexOf('.') < 0)));
  }
  function targetLabel(t) {
    if (t.kind === 'portal') return 'ZNAS portal';
    if (t.kind === 'url') return `${t.scheme}://${t.addr}:${t.port}`;
    if (t.kind === 'service' && targets) {
      const s = targets.find(x => x.kind === 'service' && x.ref === t.ref);
      if (s) return s.name;
    }
    return `${t.ref} :${t.port}`;
  }
  function topbar(title, actions) {
    return `<div class="fw-topbar"><h2>${E(title)}</h2><span class="fw-sp"></span>${actions || ''}</div>`;
  }

  // Small drop-down menu under a button. items: [{a, l, i}]
  function popMenu(btn, items, onPick) {
    document.querySelectorAll('.fw-picker-pop').forEach(p => p.remove());
    const p = document.createElement('div');
    p.className = 'fw-picker-pop';
    p.innerHTML = '<div class="fw-picker-list">' + items.map(it => `<div class="fw-picker-opt" data-a="${it.a}" style="display:flex;align-items:center;gap:8px">${icon(it.i, 13)}${E(it.l)}</div>`).join('') + '</div>';
    document.body.appendChild(p);
    const r = btn.getBoundingClientRect(), w = Math.max(170, r.width);
    Object.assign(p.style, { position: 'fixed', top: (r.bottom + 4) + 'px', left: Math.max(8, Math.min(r.right - w, window.innerWidth - w - 8)) + 'px', width: w + 'px', zIndex: 3000 });
    const off = ev => { if (!p.contains(ev.target)) { p.remove(); document.removeEventListener('click', off, true); } };
    setTimeout(() => document.addEventListener('click', off, true), 0);
    p.querySelectorAll('[data-a]').forEach(d => d.onclick = () => { p.remove(); document.removeEventListener('click', off, true); onPick(d.dataset.a); });
  }

  // ── Proxy control row: run state (stop/start/restart) + settings gear ──
  function proxyState() {
    const cont = (status && status.container) || {}, op = status && status.op;
    if (op) return { cls: 'warn', text: 'Web Proxy ' + op.charAt(0).toUpperCase() + op.slice(1) + '…', running: false, busy: true };
    if (!cont.exists) return { cls: 'bad', text: 'Web Proxy Not created', running: false };
    if (!cont.running) return { cls: 'bad', text: 'Web Proxy Stopped', running: false };
    if (!cont.nginx_active) return { cls: 'bad', text: 'Web Proxy Not answering', running: true };
    return { cls: 'ok', text: 'Web Proxy Running', running: true };
  }
  function nginxShort(cont) {
    const v = (cont.nginx_version || '').replace(/^nginx\//, '');
    return v ? 'nginx ' + v : '';
  }
  let opPoll = null;
  function controlRow() {
    const cont = status.container || {}, ps = proxyState(), admin = isAdmin();
    const facts = [nginxShort(cont), cont.ip].filter(Boolean).map(E).join(' · ');
    return `<div class="wp-ctl"><span class="wp-sub" style="flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${facts}</span>
      <button type="button" class="wp-run ${ps.cls}" id="wp-run" ${admin && !ps.busy ? '' : 'disabled'} title="${admin ? 'Stop, start or restart the proxy' : ''}">
        <span class="wp-dot ${ps.cls}"></span>${E(ps.text)}${admin && !ps.busy ? `<span class="fw-caret">${icon('chevron-down', 13)}</span>` : ''}</button>
      ${admin ? `<button type="button" class="fw-icon-btn" id="wp-gear" title="Proxy settings" aria-label="Proxy settings">${icon('settings', 16)}</button>` : ''}</div>`;
  }
  function bindControlRow(el) {
    const run = el.querySelector('#wp-run'), gear = el.querySelector('#wp-gear');
    if (gear) gear.onclick = () => settingsDialog();
    // While a start/stop/restart runs, follow it until it ends.
    clearTimeout(opPoll);
    if (proxyState().busy) opPoll = setTimeout(() => { if (page === 'wp-hosts' && document.body.contains(el)) reload(); }, 2000);
    if (!run || run.disabled) return;
    run.onclick = e => {
      e.stopPropagation();
      document.querySelectorAll('.fw-picker-pop').forEach(p => p.remove());
      const ps = proxyState(), cont = status.container || {};
      const items = cont.exists ? (ps.running
        ? [{ a: 'restart', l: 'Restart', i: 'refresh-cw' }, { a: 'stop', l: 'Stop', i: 'power' }]
        : [{ a: 'start', l: 'Start', i: 'play' }])
        : [{ a: 'start', l: 'Create and start', i: 'play' }];
      popMenu(run, items, a => {
        const go = () => { status.op = a === 'stop' ? 'stopping' : a === 'restart' ? 'restarting' : 'starting'; render(); return postJob('POST', '/api/webproxy/container/' + a, undefined,
          a === 'stop' ? 'Stopping the proxy' : a === 'restart' ? 'Restarting the proxy' : 'Starting the proxy').then(r2 => { if (!r2.ok) { toast(errText(r2), 'error'); reload(); } }); };
        if (a === 'stop') confirmBox('Stop the Web Proxy', 'Every web address stops answering until you start the proxy again. It stays stopped after a restart of this NAS. Settings and certificates are kept.', 'Stop', go, true);
        else if (a === 'restart') confirmBox('Restart the Web Proxy', 'The web addresses stop answering for a few seconds while the proxy container restarts.', 'Restart', go);
        else go();
      });
    };
  }

  // ── Proxy settings (gear) ──────────────────────────────────────────────
  function settingsDialog() {
    const c = cfg(), s = c.settings || {}, cont = status.container || {}, st = status.state || {};
    let autoUpd = !s.no_auto_update, digest = !!s.weekly_digest, keepQ = !!s.keep_query;
    // Automatic blocking (0 in the config = the default).
    let ab = !s.auto_block_off, abDouble = !s.block_no_doubling;
    let abFirst = String(s.block_minutes || 60), abMax = String(s.block_max_minutes || 10080);
    const upd = st.updated_at && !st.updated_at.startsWith('0001')
      ? `Last update ${E(new Date(st.updated_at).toLocaleString())}${st.update_summary ? ' · ' + E(st.update_summary) : ''}`
      : 'Not updated by ZNAS yet';
    const body = document.createElement('div');
    body.innerHTML = `
      <div class="wp-k" style="margin-bottom:2px;display:flex;align-items:center;gap:6px">Listening ${info('Listening', 'Where visitors reach your web addresses: addresses of this server (home network, virtual IPs…) and, with the Firewall feature, your internet connection itself (PPPoE included, even when its address changes). With nothing chosen, the server’s main address is used.')}</div>
      <div id="wps-listen"><div class="wp-sub">Loading…</div></div>
      <div class="wp-k" style="margin:16px 0 2px">nginx</div>
      <div class="wp-set-row"><div class="wp-set-t">
          <div style="font-weight:600;font-size:14px">${E(nginxShort(cont) || 'nginx (version unknown: proxy stopped)')}</div>
          <div class="wp-sub">${cont.nginx_package ? 'Debian package ' + E(cont.nginx_package) : ''}</div></div>
        <button class="fw-btn" id="wps-upd-now" ${cont.running ? '' : 'disabled'}>${icon('download', 13)}Update now</button></div>
      <div class="wp-set-row"><div id="wps-auto"></div><div class="wp-set-t">${lab('Nightly update of nginx', 'Nightly update', 'Every night between 3 and 6 a.m., ZNAS updates nginx and the other packages of the proxy container (for example OpenSSL) from Debian stable, checks the configuration and reloads nginx. Web addresses keep answering during the update. Security fixes are also installed automatically by Debian even when this is off.')}
          <div class="wp-sub">${upd}</div>${st.update_error ? `<div class="wp-hint bad" style="align-items:flex-start">${icon('alert-triangle', 12)}<span>${E(st.update_error)}</span></div>` : ''}</div></div>
      <div class="wp-k" style="margin:16px 0 2px;display:flex;align-items:center;gap:6px">Automatic blocking ${info('Automatic blocking', 'Blocks an address from the internet that keeps failing to sign in or keeps asking for pages that are refused or do not exist (scanners looking for weak spots). It only watches web addresses open beyond your home network, and never blocks home-network addresses. Blocked addresses appear in <b>Access report → Blocked</b>, where you can lift a block early. Changes apply to new blocks; current ones keep their end time.')}</div>
      <div class="wp-set-row"><div id="wps-ab"></div><div class="wp-set-t"><div style="font-size:13px;font-weight:600">Block probing and password guessing</div>
        <div class="wp-sub">Off: nothing is blocked automatically (blocks you add by hand still apply).</div></div></div>
      <div id="wps-ab-opts">
        <div class="fw-row2" style="margin:4px 0 2px">
          <div class="fw-field" style="margin:0">${lab('Failed logins', 'Failed logins', 'Wrong user name or password (Basic Auth or Login Screen) from one address on one web address within 10 minutes. 3 to 1000; default 10.')}<input type="number" id="wps-ab-logins" min="3" max="1000" value="${s.block_logins || 10}"></div>
          <div class="fw-field" style="margin:0">${lab('Refused or missing pages', 'Refused or missing pages', 'Answers 401, 403 or 404 to one address on one web address within 10 minutes: typical of scanners trying known paths. 10 to 10000; default 50. Raise it if an app of yours shows many missing pages to normal visitors.')}<input type="number" id="wps-ab-errors" min="10" max="10000" value="${s.block_errors || 50}"></div></div>
        <div class="wp-sub" style="margin:2px 0 6px">within 10 minutes, whichever comes first</div>
        <div class="fw-row2" style="margin:4px 0 2px">
          <div class="fw-field" style="margin:0">${lab('Block for', 'Block for', 'How long the first block of an address lasts. “Until lifted by hand” keeps it until you remove it in Access report → Blocked.')}<div id="wps-ab-first"></div></div>
          <div class="fw-field" style="margin:0" id="wps-ab-maxf">${lab('Longest block', 'Longest block', 'With doubling on, an address blocked again gets twice as long each time (1 h, 2 h, 4 h…) up to this.')}<div id="wps-ab-max"></div></div></div>
        <div class="wp-set-row"><div id="wps-ab-dbl"></div><div class="wp-set-t"><div style="font-size:13px">Double the time for each repeat</div><div class="wp-sub">Repeats are counted over the last 30 days.</div></div></div>
      </div>
      <div class="wp-k" style="margin:16px 0 2px">Access logs</div>
      <div class="wp-set-row"><div class="wp-set-t"><div style="font-size:13px">Stored in ${E(s.stats_dir || 'memory only (lost at restart)')}</div></div>
        <button class="fw-btn" id="wps-pool">${icon('database', 13)}Change pool</button></div>
      <div class="wp-set-row"><div class="wp-set-t">${lab('Keep detailed logs (days)', 'Retention', 'How long the detailed request logs and visits are kept, 7 to 730 days. Daily summaries for the charts are kept 2 years.')}</div>
        <input type="number" id="wps-ret" min="7" max="730" value="${s.retention_days || 90}" style="width:90px"></div>
      <div class="wp-set-row"><div id="wps-kq"></div><div class="wp-set-t">${lab('Keep full addresses in logs', 'Query strings', 'Off (recommended): only the path of each request is logged, e.g. <b>/api/assets</b>. On: the full address including what follows “?”, which can contain search terms or access tokens.')}</div></div>
      <div class="wp-set-row"><div id="wps-digest"></div><div class="wp-set-t">${lab(icon('mail', 13) + ' Weekly summary by e-mail', 'Weekly summary by e-mail', 'Every Monday morning, an <b>e-mail</b> with the summary of the last 7 days (requests, visitors, places, networks, devices, proxy users, blocked addresses, certificates) is sent to the e-mail recipients set in <b>Settings → Notifications → Email</b>. It is not sent to the other notification channels (ntfy, Gotify, Pushover, syslog). <b>Send now</b> e-mails the summary of the last 7 days right away.')}
          <div class="wp-sub" id="wps-mailst">${status.email_ready ? 'Sent to the e-mail recipients of Settings → Notifications' : 'E-mail is not set up yet: Settings → Notifications → Email'}</div></div>
        <button class="fw-btn" id="wps-digest-now" ${status.email_ready ? '' : 'disabled'} title="E-mail the summary of the last 7 days now">${icon('mail', 13)}Send now</button></div>
      <div class="wp-k" style="margin:16px 0 2px;display:flex;align-items:center;gap:6px">Local DNS ${info('Local DNS', 'Devices at home then reach the web addresses directly through this server, instead of going out to your public address and back (which many routers do not allow). The Firewall’s DNS server answers each web address with this server’s address on the network that asks. The list follows your web addresses automatically. Ports 80 and 443 of the chosen addresses lead to the proxy.')}</div>
      <div id="wps-ldns"><div class="wp-sub">Loading…</div></div>
      <div class="wp-k" style="margin:16px 0 2px">Maintenance</div>
      <div class="wp-set-row"><div class="wp-set-t"><div style="font-size:13px">Rebuild proxy</div><div class="wp-sub">A fresh container from your settings. Nothing is lost.</div></div>
        <button class="fw-btn" id="wps-rebuild">${icon('wrench', 13)}Rebuild</button></div>`;
    const m = modal({ title: 'Web Proxy settings', body, width: 560, buttons: [
      { label: 'Cancel' },
      { label: 'Save', cls: 'btn-primary', onClick: async (close) => {
        const ret = +body.querySelector('#wps-ret').value;
        if (!(ret >= 7 && ret <= 730)) { toast('Keep logs between 7 and 730 days', 'error'); return; }
        const abl = +body.querySelector('#wps-ab-logins').value, abe = +body.querySelector('#wps-ab-errors').value;
        if (ab && !(abl >= 3 && abl <= 1000)) { toast('Failed logins before blocking: 3 to 1000', 'error'); return; }
        if (ab && !(abe >= 10 && abe <= 10000)) { toast('Refused or missing pages before blocking: 10 to 10000', 'error'); return; }
        const payload = { auto_update: autoUpd, weekly_digest: digest, keep_query: keepQ, retention_days: ret,
          auto_block: ab, block_doubling: abDouble, block_minutes: +abFirst, block_max_minutes: +abMax };
        if (abl >= 3 && abl <= 1000) payload.block_logins = abl;
        if (abe >= 10 && abe <= 10000) payload.block_errors = abe;
        if (lst && !lst.direct_ip && body.querySelector('#wps-lhttps')) {
          const hs = +body.querySelector('#wps-lhttps').value, hp = +body.querySelector('#wps-lhttp').value;
          if (!(hs >= 1 && hs <= 65535) || !(hp >= 1 && hp <= 65535)) { toast('Ports must be between 1 and 65535', 'error'); return; }
          if (hs === hp) { toast('HTTP and HTTPS need different ports', 'error'); return; }
          Object.assign(payload, { listen_ips: lst.ips, listen_ifaces: lst.ifaces, https_port: hs, http_port: hp, no_http: !!lst.no_http });
        }
        if (ldns && ldns.available) payload.local_dns = ldns.interfaces.filter(x => x.selected).map(x => ({ interface: x.id, ip: x.ip }));
        close();
        const r = await postJob('PUT', '/api/webproxy/settings', payload, 'Saving Web Proxy settings');
        if (!r.ok) toast(errText(r), 'error');
      } },
    ] });
    // Listening: addresses and internet interfaces, ports, and what the
    // internet router needs.
    let lst = null;
    const drawListen = () => {
      const box = body.querySelector('#wps-listen');
      if (!lst) return;
      if (lst.direct_ip) {
        box.innerHTML = `<div class="wp-hint" style="align-items:flex-start;white-space:normal">${icon('info', 12)}<span>The proxy has its own address on your network, <b>${E(lst.direct_ip)}</b>, ports 443 and 80: forward your internet router’s ports 443 and 80 to it.</span></div>`;
        return;
      }
      const hsIn = body.querySelector('#wps-lhttps'), hpIn = body.querySelector('#wps-lhttp');
      const hs = hsIn ? +hsIn.value || 443 : lst.https_port, hp = hpIn ? +hpIn.value || 80 : lst.http_port;
      const off80 = !!lst.no_http && !(lst.http01_domains || []).length;
      const row = (key, i, on, title, sub, tag) => `<div class="wp-set-row" style="padding:7px 0"><div data-${key}="${i}"></div>
          <div class="wp-set-t"><div style="font-size:13px;font-weight:600">${title}${tag ? ` <span class="wp-pill">${E(tag)}</span>` : ''}</div><div class="wp-sub">${sub}</div></div></div>`;
      let h = `<div class="fw-row2" style="margin:4px 0 6px">
          <div class="fw-field" style="margin:0">${lab('HTTPS port', 'HTTPS port', 'The port visitors connect to on the chosen addresses. 443 is the standard one: addresses then work without a port number.')}<input type="number" id="wps-lhttps" min="1" max="65535" value="${hs}"></div>
          <div class="fw-field" style="margin:0">${lab('HTTP port', 'HTTP port', 'Plain HTTP: redirects visitors to HTTPS, and Let’s Encrypt’s port-80 check (domains without a DNS provider) arrives here. 80 is the standard one.')}<input type="number" id="wps-lhttp" min="1" max="65535" value="${hp}" ${off80 ? 'disabled' : ''}></div></div>`;
      const need80 = lst.http01_domains || [];
      h += `<div class="wp-set-row" style="padding:7px 0${need80.length ? ';opacity:.5' : ''}"><div id="wps-no80"></div>
          <div class="wp-set-t">${lab('Disable port 80', 'Disable port 80', 'Port 80 is only needed for domains whose certificate is checked on port 80 (domains without a DNS provider), and for the redirect from http:// to https://. With every domain checked through DNS, turning it off publishes no port 80 at all: no port on this server’s addresses and no Firewall forward. Visitors typing http:// then get no answer, and browsers try https:// first nowadays.')}
          <div class="wp-sub">${need80.length ? `Needed for the certificate of ${E(need80.join(', '))} (checked on port 80): switch ${need80.length === 1 ? 'that domain' : 'those domains'} to a DNS provider first.` : off80 ? 'Port 80 is not published: only HTTPS is reachable.' : 'Not needed for certificates: every domain is checked through DNS.'}</div></div></div>`;
      h += `<div class="wp-sub" style="margin:8px 0 0;font-weight:600">Internet connection</div>`;
      if (!lst.firewall) h += `<div style="opacity:.5"><div class="wp-sub" style="padding:6px 0">${icon('info', 12)} With the Firewall feature, the proxy can listen directly on your internet connection (PPPoE included, even when its address changes).</div></div>`;
      else if (!lst.interfaces.length) h += `<div class="wp-sub" style="padding:6px 0">The Firewall has no internet interface.</div>`;
      else h += lst.interfaces.map((x, i) => row('lif', i, lst.ifaces.includes(x.id), E(x.name), `${E(x.device)}${x.address ? ' · now ' + E(x.address) : ' · no address now'}`, x.kind === 'pppoe' ? 'PPPoE' : '')).join('');
      h += `<div class="wp-sub" style="margin:8px 0 0;font-weight:600">Addresses of this server</div>`;
      h += lst.addresses.map((a, i) => row('lip', i, lst.ips.includes(a.ip), `<span style="font-family:monospace">${E(a.ip)}</span>`, `${a.name ? E(a.name) + ' · ' : ''}${E(a.device)}`, a.kind === 'virtual' ? 'virtual IP' : '')).join('') || '<div class="wp-sub">No address found.</div>';
      const auto = !lst.ips.length && !lst.ifaces.length;
      if (auto) h += `<div class="wp-sub" style="margin-top:4px">Nothing chosen: the main address <b>${E(lst.primary_ip || '?')}</b> is used.</div>`;
      // What the internet needs.
      const at = lst.ips[0] || (auto ? lst.primary_ip : '') || '';
      const onWan = lst.ifaces.length > 0;
      let g = `<b>Visitors from the internet must reach at least one of these.</b> `;
      if (onWan) {
        g += 'The proxy listens directly on your internet connection' + (hs === 443 ? '.' : `, on port <b>${hs}</b>: addresses are then opened as <span style="font-family:monospace">https://name:${hs}</span>. Set that public port on your domains (Domains &amp; certs → domain → Advanced → Public HTTPS port).`);
      } else {
        g += `Your home internet router probably needs a <b>port forwarding</b> rule (often under NAT, Port forwarding or Virtual server):<div style="display:grid;grid-template-columns:auto auto auto;gap:2px 12px;margin:6px 0;font-family:monospace;font-size:12px">
          <span style="color:var(--text-3)">Public port</span><span></span><span style="color:var(--text-3)">To</span>
          <span>443</span><span>→</span><span>${E(at || 'this server')}:${hs}</span>
          ${off80 ? '' : `<span>80</span><span>→</span><span>${E(at || 'this server')}:${hp}</span>`}</div>`;
        if (hs !== 443 || hp !== 80) g += `If your internet provider blocks 443, forward another public port (e.g. 9443) to ${E(at || 'this server')}:${hs} and set it on your domains (Domains &amp; certs → domain → Advanced → Public HTTPS port). `;
        g += off80 ? 'Port 80 is disabled: remove any port 80 forward from your router.' : 'Port 80 is needed only for domains checked on port 80, and for the redirect from http://.';
      }
      h += `<div class="wp-hint" style="align-items:flex-start;white-space:normal;margin-top:8px">${icon('globe', 12)}<span>${g}</span></div>`;
      box.innerHTML = h;
      box.querySelectorAll('[data-lif]').forEach(el => { const x = lst.interfaces[+el.dataset.lif];
        toggle(el, lst.ifaces.includes(x.id), v => { lst.ifaces = v ? [...lst.ifaces, x.id] : lst.ifaces.filter(y => y !== x.id); drawListen(); }); });
      box.querySelectorAll('[data-lip]').forEach(el => { const a = lst.addresses[+el.dataset.lip];
        toggle(el, lst.ips.includes(a.ip), v => { lst.ips = v ? [...lst.ips, a.ip] : lst.ips.filter(y => y !== a.ip); drawListen(); }); });
      box.querySelector('#wps-lhttps').onchange = drawListen;
      box.querySelector('#wps-lhttp').onchange = drawListen;
      const no80 = box.querySelector('#wps-no80');
      if ((lst.http01_domains || []).length) no80.innerHTML = '<div class="fw-toggle" role="switch" aria-checked="false" aria-disabled="true"></div>';
      else toggle(no80, off80, v => { lst.no_http = v; drawListen(); });
    };
    api('GET', '/api/webproxy/listen').then(r => {
      lst = r.ok ? r.data : null;
      if (lst) { lst.interfaces = lst.interfaces || []; lst.addresses = lst.addresses || []; lst.ips = lst.ips || []; lst.ifaces = lst.ifaces || []; }
      if (!lst) body.querySelector('#wps-listen').innerHTML = `<div class="wp-hint bad">${E(errText(r))}</div>`;
      drawListen();
    });
    // Local DNS: the Firewall networks whose DNS answers the web addresses.
    let ldns = null;
    const drawLdns = () => {
      const box = body.querySelector('#wps-ldns');
      if (!ldns) return;
      const n = ldns.names.length;
      if (!ldns.available) {
        box.innerHTML = `<div style="opacity:.5;pointer-events:none" aria-disabled="true"><div class="wp-set-row"><div class="fw-toggle" role="switch" aria-checked="false" aria-disabled="true"></div><div class="wp-set-t"><div style="font-size:13px">Publish the web addresses in the Firewall’s DNS</div></div></div></div>
          <div class="wp-sub" style="margin-top:2px">${icon('info', 12)} ${E(ldns.reason)}</div>`;
        return;
      }
      box.innerHTML = ldns.interfaces.map((x, i) => `<div class="wp-set-row"><div data-ltg="${i}"></div>
          <div class="wp-set-t"><div style="font-weight:600;font-size:13px">${E(x.name)}</div><div class="wp-sub">${E(x.device)}</div></div>
          <div data-lip="${i}" style="min-width:170px;${x.selected ? '' : 'opacity:.45;pointer-events:none'}"></div></div>`).join('')
        + `<div class="wp-sub" style="margin-top:4px">${n ? `${n} name${n === 1 ? '' : 's'} published: ${E(ldns.names.slice(0, 4).join(', '))}${n > 4 ? '…' : ''}` : 'No web address yet: names are added as you create them.'}</div>`
        + (ldns.direct_ip ? `<div class="wp-hint" style="align-items:flex-start;white-space:normal">${icon('info', 12)}<span>The proxy has its own address on your network (${E(ldns.direct_ip)}): the names point to it.</span></div>` : '');
      ldns.interfaces.forEach((x, i) => {
        toggle(box.querySelector(`[data-ltg="${i}"]`), x.selected, v => { x.selected = v; if (v && !x.ip) x.ip = x.ips[0] || ''; drawLdns(); });
        const el = box.querySelector(`[data-lip="${i}"]`);
        if (!x.ips.length) el.innerHTML = '<span class="wp-sub">no IPv4 address</span>';
        else if (x.ips.length === 1) { el.innerHTML = `<span style="font-family:monospace;font-size:13px">${E(x.ips[0])}</span>`; if (x.selected) x.ip = x.ips[0]; }
        else picker(el, x.ips.map(ip => ({ value: ip, label: ip })), x.ip || x.ips[0], v => { x.ip = v; });
        if (x.selected && !x.ip) x.ip = x.ips[0] || '';
      });
    };
    api('GET', '/api/webproxy/local-dns').then(r => {
      ldns = r.ok ? r.data : { available: false, reason: errText(r), interfaces: [], names: [] };
      ldns.interfaces = ldns.interfaces || []; ldns.names = ldns.names || [];
      drawLdns();
    });
    toggle(body.querySelector('#wps-auto'), autoUpd, v => { autoUpd = v; });
    // Automatic blocking.
    const abDur = [['15', '15 minutes'], ['60', '1 hour'], ['360', '6 hours'], ['1440', '1 day'], ['10080', '7 days'], ['43200', '30 days'], ['525600', '1 year']];
    const abFirstOpts = [...abDur.slice(0, 6), ['-1', 'Until lifted by hand']];
    if (!abFirstOpts.some(o => o[0] === abFirst)) abFirstOpts.unshift([abFirst, abFirst + ' minutes']);
    if (!abDur.some(o => o[0] === abMax)) abDur.unshift([abMax, abMax + ' minutes']);
    const abSync = () => {
      const opts = body.querySelector('#wps-ab-opts');
      opts.style.opacity = ab ? '' : '.45'; opts.style.pointerEvents = ab ? '' : 'none';
      const fixed = abFirst === '-1';
      const mf = body.querySelector('#wps-ab-maxf');
      mf.style.opacity = (abDouble && !fixed) ? '' : '.45'; mf.style.pointerEvents = (abDouble && !fixed) ? '' : 'none';
      if (+abMax < +abFirst && !fixed) { abMax = abFirst; drawMax(); }
    };
    const drawMax = () => picker(body.querySelector('#wps-ab-max'), abDur.map(([value, label]) => ({ value, label })), abMax, v => { abMax = v; if (+abMax < +abFirst) { abFirst = abMax; drawFirst(); } abSync(); });
    const drawFirst = () => picker(body.querySelector('#wps-ab-first'), abFirstOpts.map(([value, label]) => ({ value, label })), abFirst, v => { abFirst = v; abSync(); });
    toggle(body.querySelector('#wps-ab'), ab, v => { ab = v; abSync(); });
    toggle(body.querySelector('#wps-ab-dbl'), abDouble, v => { abDouble = v; abSync(); });
    drawFirst(); drawMax(); abSync();
    toggle(body.querySelector('#wps-kq'), keepQ, v => { keepQ = v; });
    toggle(body.querySelector('#wps-digest'), digest, v => { digest = v; });
    body.querySelector('#wps-digest-now').onclick = async (e) => {
      const btn = e.currentTarget, st = body.querySelector('#wps-mailst');
      btn.disabled = true; st.className = 'wp-sub'; st.textContent = 'Sending the e-mail…';
      const r = await api('POST', '/api/webproxy/digest/send');
      btn.disabled = false;
      if (r.ok) { st.className = 'wp-hint ok'; st.innerHTML = icon('check-circle', 12) + ' E-mail sent: summary of the last 7 days'; }
      else { st.className = 'wp-hint bad'; st.innerHTML = icon('alert-triangle', 12) + ' ' + E(errText(r)); }
    };
    body.querySelector('#wps-pool').onclick = () => { m.close(); enableDialog(); };
    body.querySelector('#wps-upd-now').onclick = () => { m.close(); postJob('POST', '/api/webproxy/update', undefined, 'Updating the proxy').then(r => { if (!r.ok) toast(errText(r), 'error'); }); };
    body.querySelector('#wps-rebuild').onclick = () => { m.close(); confirmBox('Rebuild proxy', 'The web addresses stop answering for about a minute while a fresh proxy container is created. Configuration and certificates are kept by ZNAS.', 'Rebuild',
      () => postJob('POST', '/api/webproxy/rebuild', undefined, 'Rebuilding the proxy')); };
  }

  // ══ Page: Web addresses ════════════════════════════════════════════════
  function renderHosts(el) {
    const c = cfg(), s = status;
    const cont = s.container || {};
    const admin = isAdmin();
    let html = s.virt_enabled && c.enabled ? controlRow() : '';
    html += '<div class="fw-ids-proxy"></div>';
    html += topbar('Web addresses', admin && c.domains.length && c.enabled ? `<button class="fw-btn fw-apply" id="wp-add">${icon('plus', 14)}Add web address</button>` : '');

    if (!s.virt_enabled) {
      el.innerHTML = html + `<div class="fw-card"><div class="fw-card-h">${icon('alert-triangle', 16)}<span class="fw-name">Virtualization is off</span></div>
        <p class="wp-sub" style="font-size:13px">The Web Proxy runs in a small isolated container. Turn on VMs &amp; Containers first (Virtual Infra), then come back here.</p></div>`;
      return;
    }

    // Setup steps until the first address exists.
    const stepDomain = c.domains.length > 0, stepHost = c.hosts.length > 0;
    if (!stepHost) {
      html += `<div class="fw-card"><div class="fw-card-h">${icon('sparkles', 16)}<span class="fw-name">Set up your web addresses</span>
        ${info('What is the Web Proxy?', 'It gives apps on this NAS a real web address such as <b>photos.your-domain</b> with a valid HTTPS certificate, renewed automatically. You choose who may use each address: only your home network, the whole internet, or groups you define. Every visit is recorded in the access report.')}</div>
        <div class="wp-steps" style="margin-top:10px">
          <div class="wp-step${stepDomain ? ' done' : ''}"><span class="wp-n">1</span><b>Your domain</b><div class="wp-sub" style="margin:6px 0 10px">A name you own, or a free one from DuckDNS.</div>
            ${admin ? `<button class="fw-btn" id="wp-s1">${stepDomain ? icon('check', 13) + 'Added' : icon('plus', 13) + 'Add your domain'}</button>` : ''}</div>
          <div class="wp-step"><span class="wp-n">2</span><b>Your first address</b><div class="wp-sub" style="margin:6px 0 10px">Pick an app and a name for it.</div>
            ${admin ? `<button class="fw-btn" id="wp-s3" ${stepDomain ? '' : 'disabled'}>${icon('plus', 13)}Add web address</button>` : ''}</div>
        </div></div>`;
    }

    // Status strip.
    const certs = s.certs || [];
    const soon = certs.filter(x => { const d = daysLeft(x.not_after); return d !== null && d < 14; }).length;
    const failing = certs.filter(x => x.last_error).length;
    html += `<div class="wp-strip">
      <div class="fw-card"><div class="wp-k">Certificates</div><div class="wp-v"><span class="wp-dot ${failing ? 'bad' : soon ? 'warn' : certs.length ? 'ok' : 'off'}"></span>${certs.length ? (failing ? failing + ' failing' : soon ? soon + ' expiring soon' : 'All valid') : 'None yet'}</div>
        <div class="wp-sub">${certs.length} certificate${certs.length === 1 ? '' : 's'}, renewed automatically</div></div>
      <div class="fw-card"><div class="wp-k">Addresses</div><div class="wp-v">${c.hosts.filter(h => h.enabled).length} active</div>
        <div class="wp-sub">${c.hosts.filter(h => h.enabled && h.group === 'all').length} on the internet</div></div>
    </div>`;
    if (s.state && s.state.last_error) {
      html += `<div class="fw-card" style="border-color:#ff453a55"><div class="wp-hint bad" style="margin:0;align-items:flex-start">${icon('alert-triangle', 14)}<span>Last change could not be applied: ${E(s.state.last_error)}. The previous configuration is still serving.</span></div></div>`;
    }

    // Address list.
    if (c.hosts.length) {
      html += `<div class="fw-card" style="padding:0;overflow:auto"><table class="fw-table"><thead><tr>
        <th></th><th>Address</th><th>Goes to</th><th>Who can use it</th><th class="wp-hide-sm">Certificate</th><th></th></tr></thead><tbody>`;
      c.hosts.slice().sort((a, b) => a.fqdn.localeCompare(b.fqdn)).forEach(h => {
        const cert = certFor(h.fqdn);
        const dl = cert ? daysLeft(cert.not_after) : null;
        let dot = 'ok', certTxt = '';
        if (!h.enabled) { dot = 'off'; certTxt = 'Disabled'; }
        else if (!cert || dl === null) { dot = cert && cert.last_error ? 'bad' : 'warn'; certTxt = cert && cert.last_error ? 'Failed: ' + cert.last_error : 'Waiting for certificate'; }
        else if (dl < 14) { dot = 'warn'; certTxt = `Expires in ${dl} days`; }
        else certTxt = `Valid until ${fmtDate(cert.not_after)}`;
        html += `<tr data-id="${E(h.id)}">
          <td><span class="wp-dot ${dot}"></span></td>
          <td><div class="wp-row-addr">${h.enabled ? `<a href="${E(publicURL(h))}" target="_blank" rel="noopener">${E(h.fqdn)} ${icon('external-link', 11)}</a>` : E(h.fqdn)}</div>
            ${h.aliases && h.aliases.length ? `<div class="wp-sub">also ${E(h.aliases.join(', '))}</div>` : ''}${h.owner ? `<div class="wp-sub">App: ${E(h.owner.replace(/^app:/, ''))}</div>` : ''}</td>
          <td>${E(targetLabel(h.target))}</td>
          <td>${groupPill(h.group)}${hostNeedsLogin(h) ? ` <span class="wp-pill" title="Some visitors sign in with a proxy user">${icon('key', 11)}Login</span>` : ''}</td>
          <td class="wp-hide-sm"><span class="wp-sub" style="white-space:normal">${E(certTxt)}</span></td>
          <td style="text-align:right;white-space:nowrap"><button type="button" class="wp-run wp-state ${h.enabled ? 'ok' : ''}" data-act="state" ${admin ? '' : 'disabled'} title="${admin ? (h.enabled ? 'Answering: click to disable' : 'Not answering: click to enable') : ''}">${h.enabled ? 'Enabled' : 'Disabled'}${admin ? `<span class="fw-caret">${icon('chevron-down', 12)}</span>` : ''}</button>
            ${admin ? `<button class="fw-icon-btn" data-act="edit" title="Edit">${icon('pencil', 13)}</button>
            <button class="fw-icon-btn" data-act="del" title="Delete">${icon('trash', 13)}</button>` : ''}</td></tr>`;
      });
      html += '</tbody></table></div>';
    }
    el.innerHTML = html;

    const q = s => el.querySelector(s);
    bindControlRow(el);
    if (window._sdnEnabled && typeof window.fwIDSProxyNotice === 'function') window.fwIDSProxyNotice();
    if (q('#wp-add')) q('#wp-add').onclick = () => hostDialog(null);
    if (q('#wp-s1')) q('#wp-s1').onclick = () => domainDialog(null);
    if (q('#wp-s3')) q('#wp-s3').onclick = () => hostDialog(null);
    el.querySelectorAll('tr[data-id] [data-act]').forEach(b => b.onclick = () => {
      const h = cfg().hosts.find(x => x.id === b.closest('tr').dataset.id);
      if (!h) return;
      if (b.dataset.act === 'edit') hostDialog(h);
      if (b.dataset.act === 'state') popMenu(b, h.enabled ? [{ a: 'off', l: 'Disable', i: 'x-circle' }] : [{ a: 'on', l: 'Enable', i: 'check-circle' }], a =>
        postJob('POST', '/api/webproxy/hosts', Object.assign({}, h, { enabled: a === 'on' }), (a === 'on' ? 'Enabling ' : 'Disabling ') + h.fqdn).then(r => { if (!r.ok) toast(errText(r), 'error'); }));
      if (b.dataset.act === 'del') confirmBox('Delete web address', `<b>${E(h.fqdn)}</b> will stop answering. The app behind it is not touched.`, 'Delete',
        () => postJob('DELETE', '/api/webproxy/hosts/' + encodeURIComponent(h.id), undefined, 'Removing ' + h.fqdn).then(r => { if (!r.ok) toast(errText(r), 'error'); }), true);
    });
  }

  // ── Turn on ────────────────────────────────────────────────────────────
  async function enableDialog() {
    if (status && !status.virt_enabled) { toast('Enable VMs & Containers Support first', 'error'); return; }
    const pr = await api('GET', '/api/pools');
    const pools = (pr.ok && Array.isArray(pr.data) ? pr.data : (pr.data && pr.data.pools) || []).map(p => p.name).filter(Boolean);
    let pool = pools[0] || '';
    const body = document.createElement('div');
    body.innerHTML = `<p style="font-size:13.5px;line-height:1.5;margin-top:0">ZNAS will create a small, isolated container running nginx (about 30 MB of memory). Your apps are not changed.</p>
      <div class="fw-field" data-path="pool">${lab('Keep access logs on', 'Access logs', 'Every visit is logged for the access report (who, from where, which device). Logs stay on this NAS. A dataset <b>znas-webproxy</b> is created on the pool you choose; about 1–2 MB per day for a typical home. Kept 90 days, summaries 2 years.')}
      <div id="wp-pool"></div></div>`;
    if (pools.length) picker(body.querySelector('#wp-pool'), pools.map(p => ({ value: p, label: p })), pool, v => { pool = v; });
    else body.querySelector('#wp-pool').innerHTML = '<div class="wp-hint bad">No pool found: logs would be lost at each restart. Create a pool first.</div>';
    const enabling = !window._wpEnabled;
    modal({ title: enabling ? 'Enable the Web Proxy' : 'Access log location', body, buttons: [{ label: 'Cancel' }, { label: enabling ? 'Enable' : 'Save', cls: 'btn-primary', onClick: async (close, btn) => {
      btn.disabled = true;
      const r = enabling ? await api('POST', '/api/webproxy/enable', { pool }) : await api('POST', '/api/webproxy/stats-location', { pool });
      btn.disabled = false;
      if (!r.ok) { showFieldErrors(body, r); return; }
      close();
      runJob(r.data.job_id, enabling ? 'Enabling the Web Proxy' : 'Access log location', async j => {
        await wpRefreshFeature();
        if (enabling && !j.error) toast('Web Proxy enabled: find it in Virtual Infra → Web Proxy', 'success');
      }, { feature: enabling });
    } }] });
  }

  // ── Add / edit web address ─────────────────────────────────────────────
  async function hostDialog(h) {
    if (!targets) await loadTargets();
    const c = cfg();
    const editing = !!h;
    h = h ? JSON.parse(JSON.stringify(h)) : { fqdn: '', aliases: [], target: null, group: 'home', enabled: true, options: {} };
    h.options = h.options || {};
    // Split the name into label + domain for the two-part field.
    const doms = c.domains.map(d => d.name).sort((a, b) => b.length - a.length);
    let domain = doms.find(d => h.fqdn === d || h.fqdn.endsWith('.' + d)) || (c.domains[0] && c.domains[0].name) || '';
    let label = h.fqdn && domain && h.fqdn.endsWith('.' + domain) ? h.fqdn.slice(0, -domain.length - 1) : (h.fqdn === domain ? '' : '');
    let target = h.target;

    const body = document.createElement('div');
    body.innerHTML = `
      <div class="fw-field" data-path="fqdn">${lab('Address', 'Address', 'The name people type in their browser. Use letters, digits and dashes. With a wildcard certificate (DNS method), any name directly under your domain works at once.<br><br>Leave the first part <b>empty</b> to use the domain itself (for example <b>example.com</b> instead of photos.example.com).')}
        <div class="wp-addr-in"><input type="text" id="wp-label" placeholder="photos — or empty for the domain itself" value="${E(label)}" autocomplete="off" spellcheck="false"><span class="wp-dot-sep">.</span><div id="wp-dom" style="min-width:160px"></div></div>
        <div class="wp-hint" id="wp-fqdn-hint"></div>
        <div class="wp-sub" id="wp-root-tip" style="margin-top:4px"></div></div>
      <div class="fw-field" data-path="target">${lab('Goes to', 'Goes to', 'The app or service this address opens. The list shows what ZNAS already knows: discovered services, your VMs and containers, and this NAS. Choose <b>Other address</b> for anything else on your network.')}
        <div style="display:flex;gap:6px;align-items:stretch"><div id="wp-target" style="flex:1"></div>
          <div id="wp-iport" style="display:none;align-items:center;gap:6px"><span class="wp-sub">port</span><input type="number" id="wp-iport-in" min="1" max="65535" style="width:90px"></div></div>
        <div id="wp-other" style="display:none;margin-top:8px" class="fw-row2">
          <div><div id="wp-scheme"></div></div>
          <div style="display:flex;gap:6px"><input type="text" id="wp-oaddr" placeholder="192.168.2.50" style="flex:2"><input type="number" id="wp-oport" placeholder="8080" min="1" max="65535" style="flex:1"></div>
        </div>
        <div id="wp-skipv-row" style="display:none;align-items:center;gap:10px;margin-top:10px"><div id="wp-skipv"></div>
          <div>${lab('Don’t verify the app’s certificate', 'App certificate', 'By default the proxy only connects to an https app whose certificate is signed by a public authority, and answers <b>502</b> otherwise.<br><br>Most apps on a home network (vCenter, Proxmox, iDRAC/iLO, NAS and router admin pages…) use their <b>own self-signed certificate</b>: turn this on for them. The connection to the app stays encrypted; only the check of who signed its certificate is skipped. Visitors still get the proxy’s trusted certificate.')}
          <div class="wp-sub">Turn on if the app uses its own (self-signed) certificate.</div></div></div>
        <div style="display:flex;align-items:center;gap:8px;margin-top:8px"><button type="button" class="fw-btn" id="wp-test">${icon('zap', 13)}Test</button><span class="wp-hint" id="wp-test-res" style="margin:0"></span></div></div>
      <div class="fw-field" data-path="group">${lab('Who can use it', 'Who can use it', '<b>Home network only</b>: nothing is reachable from the internet (recommended to start). <b>Internet (All)</b>: anyone can reach the address, so the app must have its own login.<br><br>On the Access &amp; users page you can create groups whose entries, read top to bottom, <b>allow</b>, ask to sign in (<b>Basic Auth</b> or a <b>Login Screen</b> with optional 2FA) or <b>deny</b> an IP address, a network, a country or your home networks. For example: your phone’s address open, Canada gets the login screen, everyone else refused.')}
        <div id="wp-group"></div><div class="wp-hint" id="wp-group-hint"></div></div>
      <details class="wp-adv"${(h.aliases && h.aliases.length) || h.options.max_body_mb || h.options.timeout_s || h.options.hsts || h.block_reputation || h.options.disable_chunked || h.options.force_http11 || (h.options.headers || []).length ? ' open' : ''}><summary>Advanced</summary>
        <div class="fw-field" style="display:flex;align-items:center;gap:10px"><div id="wp-rep"></div>
          ${lab('Block known bad addresses', 'Reputation lists', 'Refuse visitors listed on the Spamhaus DROP and FireHOL level 1 lists (hijacked networks, botnets, attackers). Lists are refreshed daily.')}</div>
        <div class="fw-field" style="display:flex;align-items:center;gap:10px"><div id="wp-hsts"></div>
          ${lab('Always use HTTPS (HSTS)', 'HSTS', 'Tells browsers to never try plain HTTP for this name for a year. Turn on once the address works: a mistake would lock browsers out until fixed.')}</div>
        <div class="fw-row2">
          <div class="fw-field" data-path="options.max_body_mb">${lab('Upload limit (MB)', 'Upload limit', 'Largest single upload accepted. Empty = 10 GB (phone video backups). 0 = unlimited.')}
            <input type="number" id="wp-maxbody" min="0" placeholder="10240" value="${h.options.max_body_mb > 0 ? h.options.max_body_mb : h.options.max_body_mb === -1 ? 0 : ''}"></div>
          <div class="fw-field" data-path="options.timeout_s">${lab('Timeout (seconds)', 'Timeout', 'How long a request may stay silent before it is cut. Empty = 300 seconds.')}
            <input type="number" id="wp-timeout" min="1" max="86400" placeholder="300" value="${h.options.timeout_s || ''}"></div>
        </div>
        <div class="fw-field" data-path="aliases">${lab('Other names (optional)', 'Other names', 'More names for the same app, separated by commas, for example <b>pics.your-domain</b>.')}
          <input type="text" id="wp-aliases" value="${E((h.aliases || []).join(', '))}" placeholder="pics.example.com"></div>
        <div class="wp-k" style="margin:18px 0 6px">Compatibility</div>
        <div class="fw-field" style="display:flex;align-items:center;gap:10px;margin-bottom:6px"><div id="wp-nochunk"></div>
          <div>${lab('Disable chunked transfer encoding', 'Chunked transfer encoding', 'The proxy reads each upload completely, then sends it with its size, and answers without chunks. Costs a little memory/disk for large uploads.')}
          <div class="wp-sub">Turn on if the app uses a legacy HTTP server implementation (e.g. Proxmox, OpenCloud).</div></div></div>
        <div class="fw-field" style="display:flex;align-items:center;gap:10px"><div id="wp-h11"></div>
          <div>${lab('Force HTTP/1.1', 'Force HTTP/1.1', 'Browsers then talk HTTP/1.1 to this address; the proxy always uses HTTP/1.1 towards the app.')}
          <div class="wp-sub">Forces the proxy to use HTTP/1.1 for these connections, disabling HTTP/2.</div></div></div>
        <div class="wp-k" style="margin:18px 0 4px;display:flex;align-items:center;gap:6px">Headers sent to the app ${info('Headers sent to the app', 'By default the proxy sends <b>Host</b>, <b>X-Real-IP</b>, <b>X-Forwarded-For</b> (the visitor’s address only), <b>X-Forwarded-Proto</b> (https), <b>X-Forwarded-Host</b> and <b>X-Forwarded-Port</b>. A header added here replaces the proxy’s own of the same name.<br><br>Values may use variables, for example <b>$host</b> or <b>$remote_addr</b>; <b>$znas_user</b> is the proxy user who signed in (Basic Auth or Login Screen), empty for visitors let in without signing in, so an app trusting it (X-WEBAUTH-USER, Remote-User) cannot be fooled.<br><br><b>Secret</b> values (a password to the app) are never shown again.')}</div>
        <div id="wp-hdrs"></div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px">
          <button type="button" class="fw-btn" id="wp-hdr-add">${icon('plus', 13)}Add header</button>
          <button type="button" class="fw-btn" id="wp-hdr-preset">${icon('sparkles', 13)}Presets<span class="fw-caret">${icon('chevron-down', 12)}</span></button></div>
        <div class="wp-sub" id="wp-hdr-vars" style="margin-top:8px;display:flex;flex-wrap:wrap;gap:4px;align-items:center">Insert:</div>
      </details>`;

    // Domain picker.
    picker(body.querySelector('#wp-dom'), c.domains.map(d => ({ value: d.name, label: d.name })), domain, v => { domain = v; checkName(); });
    // Target picker.
    const topts = (targets || []).map((t, i) => ({ value: 't' + i, label: t.name + (t.port && t.kind !== 'portal' ? ' :' + t.port : ''), section: t.group, hint: t.addr || '' }));
    topts.push({ value: 'other', label: 'Other address…', section: 'Other' });
    let tval = '';
    if (target) {
      const i = (targets || []).findIndex(t => t.kind === target.kind && (t.ref || '') === (target.ref || '') && (target.kind !== 'instance' || t.port === target.port));
      tval = target.kind === 'url' ? 'other' : i >= 0 ? 't' + i : '';
      if (!tval && target.kind === 'instance') { topts.unshift({ value: 'cur', label: target.ref + ' :' + target.port, section: 'Current' }); tval = 'cur'; }
    }
    let scheme = (target && target.scheme) || 'http';
    // https app with its own (self-signed) certificate: skip the check.
    let skipV = !!(h.target && h.target.skip_verify);
    const skipRow = body.querySelector('#wp-skipv-row');
    const setSkipV = v => { skipV = v; toggle(body.querySelector('#wp-skipv'), skipV, x => { skipV = x; body.querySelector('#wp-test-res').innerHTML = ''; }); };
    setSkipV(skipV);
    const effScheme = () => tval === 'other' ? scheme : (target && target.scheme) || '';
    const drawSkipV = () => { skipRow.style.display = effScheme() === 'https' && !(target && target.kind === 'portal' && tval !== 'other') ? 'flex' : 'none'; };
    const other = body.querySelector('#wp-other');
    const iport = body.querySelector('#wp-iport'), iportIn = body.querySelector('#wp-iport-in');
    // VMs/containers and services: the port is the user's to confirm (a
    // container may serve on 8080, a VM on 443…).
    const showOther = on => {
      other.style.display = on ? '' : 'none';
      const k = target && target.kind;
      iport.style.display = !on && (k === 'instance' || k === 'service' || k === 'app') ? 'flex' : 'none';
      if (target && target.port) iportIn.value = target.port;
    };
    iportIn.oninput = () => { if (target) target.port = +iportIn.value || 0; };
    picker(body.querySelector('#wp-target'), topts, tval, v => {
      tval = v; showOther(v === 'other');
      if (v.startsWith('t')) { const t = targets[+v.slice(1)]; target = { kind: t.kind, ref: t.ref || '', scheme: t.scheme, addr: t.kind === 'service' || t.kind === 'instance' ? '' : (t.addr || ''), port: t.port }; }
      if (v === 'other') target = null;
      showOther(v === 'other'); drawSkipV();
      body.querySelector('#wp-test-res').innerHTML = '';
    }, { search: true, width: 320, placeholder: 'Choose an app, service or address…' });
    seg(body.querySelector('#wp-scheme'), [{ value: 'http', label: 'http' }, { value: 'https', label: 'https' }], scheme, v => { scheme = v; drawSkipV(); body.querySelector('#wp-test-res').innerHTML = ''; });
    if (target && target.kind === 'url') { body.querySelector('#wp-oaddr').value = target.addr; body.querySelector('#wp-oport').value = target.port; }
    showOther(tval === 'other'); drawSkipV();
    // Group picker.
    let group = h.group || 'home';
    const gopts = () => cfg().groups.map(g => ({ value: g.id, label: g.name })).concat([{ value: '__new', label: '+ New access group…', section: ' ' }]);
    const gp = picker(body.querySelector('#wp-group'), gopts(), group, v => {
      if (v === '__new') { gp.set(group); groupDialog(null, ng => { if (ng) { group = ng; reloadThen(() => gp.setOptions(gopts()) || gp.set(ng)); } }); return; }
      group = v; groupHint();
    });
    const groupHint = () => {
      const hint = body.querySelector('#wp-group-hint');
      const needs = hostNeedsLogin({ group });
      const page = hostLoginPage({ group });
      hint.innerHTML = needs ? `${icon(page ? 'log-in' : 'key', 12)}Some visitors of this group ${page ? 'get the login screen' : 'get the Basic Auth prompt'}: choose which proxy users may open this address on the Access &amp; users page.` : '';
    };
    groupHint();
    let rep = !!h.block_reputation, hsts = !!h.options.hsts;
    toggle(body.querySelector('#wp-rep'), rep, v => { rep = v; });
    toggle(body.querySelector('#wp-hsts'), hsts, v => { hsts = v; });
    let noChunk = !!h.options.disable_chunked, h11 = !!h.options.force_http11;
    toggle(body.querySelector('#wp-nochunk'), noChunk, v => { noChunk = v; });
    toggle(body.querySelector('#wp-h11'), h11, v => { h11 = v; });
    // Headers editor.
    const hdrs = (h.options.headers || []).map(x => Object.assign({}, x));
    let lastVal = null;
    const hbox = body.querySelector('#wp-hdrs');
    const drawHdrs = () => {
      hbox.innerHTML = hdrs.length ? `<div style="display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.6fr) auto auto;gap:6px;align-items:center">
          <span class="wp-sub">Name</span><span class="wp-sub">Value</span><span class="wp-sub" title="Secret: never shown again">Secret</span><span></span>
          ${hdrs.map((x, i) => `<input type="text" data-hn="${i}" value="${E(x.name)}" placeholder="X-Header" spellcheck="false" autocomplete="off">
            <input type="${x.secret ? 'password' : 'text'}" data-hv="${i}" value="${E(x.value)}" placeholder="${x.secret && x.value_set ? '(unchanged)' : 'value or $variable'}" spellcheck="false" autocomplete="off" style="font-family:monospace;font-size:12.5px">
            <div data-hs="${i}"></div>
            <button type="button" class="fw-icon-btn" data-hd="${i}" title="Remove">${icon('trash', 13)}</button>`).join('')}</div>`
        : '<div class="wp-sub">No custom header.</div>';
      hbox.querySelectorAll('[data-hn]').forEach(el => el.oninput = () => { hdrs[+el.dataset.hn].name = el.value.trim(); });
      hbox.querySelectorAll('[data-hv]').forEach(el => { el.oninput = () => { hdrs[+el.dataset.hv].value = el.value; }; el.onfocus = () => { lastVal = el; }; });
      hbox.querySelectorAll('[data-hs]').forEach(el => { const x = hdrs[+el.dataset.hs]; toggle(el, !!x.secret, v => { x.secret = v; if (!v && x.value_set && !x.value) x.value_set = false; drawHdrs(); }); });
      hbox.querySelectorAll('[data-hd]').forEach(el => el.onclick = () => { hdrs.splice(+el.dataset.hd, 1); drawHdrs(); });
    };
    const putHdr = (name, value, secret) => {
      const i = hdrs.findIndex(x => x.name.toLowerCase() === name.toLowerCase());
      const v = { name, value, secret: !!secret };
      if (i >= 0) hdrs[i] = v; else hdrs.push(v);
    };
    drawHdrs();
    body.querySelector('#wp-hdr-add').onclick = () => { hdrs.push({ name: '', value: '' }); drawHdrs(); const n = hbox.querySelectorAll('[data-hn]'); n[n.length - 1].focus(); };
    const VARS = [['$host', 'the name visited'], ['$remote_addr', 'visitor address'], ['$proxy_add_x_forwarded_for', 'forwarded chain + visitor'], ['$scheme', 'https'], ['$request_uri', 'path and query'], ['$znas_user', 'signed-in proxy user']];
    const vbox = body.querySelector('#wp-hdr-vars');
    VARS.forEach(([v, t]) => { const b = document.createElement('button'); b.type = 'button'; b.className = 'wp-pill'; b.style.cssText = 'cursor:pointer;font-family:monospace;border:0';
      b.textContent = v; b.title = t;
      b.onmousedown = e => e.preventDefault(); // keep the value field focused
      b.onclick = () => {
        const el = lastVal && document.body.contains(lastVal) ? lastVal : null;
        if (!el) { toast('Click in a value first', 'info'); return; }
        const a = el.selectionStart ?? el.value.length, z = el.selectionEnd ?? el.value.length;
        el.value = el.value.slice(0, a) + v + el.value.slice(z); el.dispatchEvent(new Event('input'));
        el.focus(); el.setSelectionRange(a + v.length, a + v.length);
      };
      vbox.appendChild(b); });
    body.querySelector('#wp-hdr-preset').onclick = e => popMenu(e.currentTarget, [
      { a: 'fwd', l: 'Standard forwarding headers', i: 'arrow-right' },
      { a: 'user', l: 'Signed-in user (X-WEBAUTH-USER)', i: 'user' },
      { a: 'basic', l: 'Sign in to the app (Basic Auth)…', i: 'key' },
    ], a => {
      if (a === 'fwd') { putHdr('Host', '$host'); putHdr('X-Real-IP', '$remote_addr'); putHdr('X-Forwarded-For', '$proxy_add_x_forwarded_for'); putHdr('X-Forwarded-Proto', '$scheme'); drawHdrs(); }
      if (a === 'user') { putHdr('X-WEBAUTH-USER', '$znas_user'); drawHdrs(); }
      if (a === 'basic') {
        const b2 = document.createElement('div');
        b2.innerHTML = `<p class="wp-sub" style="margin-top:0;font-size:13px">The proxy signs in to the app with this account for every visitor (header <b>Authorization: Basic …</b>, kept secret). Use it only behind an access group that already restricts who gets in.</p>
          <div class="fw-row2"><div class="fw-field"><label>User name</label><input type="text" id="wp-ba-u" autocomplete="off" spellcheck="false"></div>
          <div class="fw-field"><label>Password</label><input type="password" id="wp-ba-p" autocomplete="new-password"></div></div>`;
        modal({ title: 'Sign in to the app', body: b2, width: 460, buttons: [{ label: 'Cancel' }, { label: 'Add', cls: 'btn-primary', onClick: close => {
          const u = b2.querySelector('#wp-ba-u').value, pw = b2.querySelector('#wp-ba-p').value;
          if (!u || u.includes(':')) { toast('Enter a user name (without “:”)', 'error'); return; }
          const enc = btoa(String.fromCharCode(...new TextEncoder().encode(u + ':' + pw)));
          putHdr('Authorization', 'Basic ' + enc, true); close(); drawHdrs();
        } }] });
      }
    });

    const labelIn = body.querySelector('#wp-label');
    const hint = body.querySelector('#wp-fqdn-hint');
    function fqdn() { const l = labelIn.value.trim().toLowerCase().replace(/\.$/, ''); return l ? l + '.' + domain : domain; }
    function checkName() {
      const n = fqdn();
      const dup = cfg().hosts.find(x => x.id !== h.id && (x.fqdn === n || (x.aliases || []).includes(n)));
      const d = cfg().domains.find(x => x.name === domain) || {};
      const lbl = labelIn.value.trim();
      // The domain itself: say so plainly, and offer it while a name is typed.
      const tip = body.querySelector('#wp-root-tip');
      tip.innerHTML = lbl ? `${icon('info', 12)} Leave the first part empty to use <b>${E(domain)}</b> itself. <a href="#" id="wp-use-root">Use ${E(domain)}</a>` : '';
      const ur = tip.querySelector('#wp-use-root');
      if (ur) ur.onclick = e => { e.preventDefault(); labelIn.value = ''; checkName(); labelIn.focus(); };
      if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/i.test(lbl || 'x')) { hint.className = 'wp-hint bad'; hint.innerHTML = `${icon('x-circle', 13)}Use letters, digits and dashes`; return; }
      if (dup) { hint.className = 'wp-hint bad'; hint.innerHTML = `${icon('x-circle', 13)}${E(n)} is already used`; return; }
      if (!lbl) {
        hint.className = 'wp-hint ok';
        hint.innerHTML = `${icon('check-circle', 13)}<span>The domain itself: visitors open <b>https://${E(domain)}</b>${d.challenge === 'dns01' && d.wildcard && d.dns_provider !== 'duckdns' ? ' (covered by the domain’s certificate)' : ' (its own certificate is requested, about 30 seconds)'}</span>`;
        return;
      }
      const wild = d.challenge === 'dns01' && d.wildcard && !lbl.includes('.');
      hint.className = 'wp-hint ok';
      hint.innerHTML = wild ? `${icon('check-circle', 13)}Covered by the certificate *.${E(domain)}` : `${icon('info', 13)}A certificate will be requested for ${E(n)} (about 30 seconds)`;
    }
    labelIn.oninput = checkName;
    checkName();

    function collect() {
      let t = target;
      if (tval === 'other') {
        t = { kind: 'url', scheme, addr: body.querySelector('#wp-oaddr').value.trim(), port: +body.querySelector('#wp-oport').value || 0 };
      }
      if (t) t = Object.assign({}, t, { skip_verify: t.scheme === 'https' && t.kind !== 'portal' && skipV });
      const mb = body.querySelector('#wp-maxbody').value.trim();
      return Object.assign({}, h, {
        fqdn: fqdn(),
        aliases: body.querySelector('#wp-aliases').value.split(',').map(s => s.trim().toLowerCase()).filter(Boolean),
        target: t || { kind: '', scheme: 'http', port: 0 },
        group, require_login: false, block_reputation: rep,
        options: Object.assign({}, h.options, {
          disable_chunked: noChunk, force_http11: h11,
          headers: hdrs.filter(x => x.name || x.value).map(x => ({ name: x.name, value: x.value, secret: !!x.secret, value_set: !!(x.secret && x.value_set && !x.value) })),
          hsts, max_body_mb: mb === '' ? 0 : (+mb === 0 ? -1 : +mb),
          timeout_s: +body.querySelector('#wp-timeout').value || 0,
        }),
      });
    }

    body.querySelector('#wp-test').onclick = async () => {
      const res = body.querySelector('#wp-test-res');
      const v = collect();
      let addr = v.target.addr, port = v.target.port, sch = v.target.scheme;
      if (!addr && tval.startsWith('t')) { const t = targets[+tval.slice(1)]; addr = t.addr; }
      if (!addr) { res.className = 'wp-hint'; res.innerHTML = `${icon('info', 13)}This target has no address right now (is it running?)`; return; }
      res.className = 'wp-hint'; res.innerHTML = 'Testing…';
      // Same certificate check as the proxy (portal: an internal hop, never checked).
      const skip = v.target.kind === 'portal' || !!v.target.skip_verify;
      const r = await api('POST', '/api/webproxy/targets/test', { scheme: sch, addr, port, skip_verify: skip });
      if (!r.ok) { res.className = 'wp-hint bad'; res.innerHTML = `${icon('x-circle', 13)}${E(errText(r))}`; return; }
      const d = r.data;
      if (d.cert_untrusted) {
        res.className = 'wp-hint bad';
        res.innerHTML = `${icon('x-circle', 13)}<span>The proxy would answer <b>502</b>: the app’s certificate is not trusted (${E(d.error)})${d.status ? `. Without the check it answers ${httpCode(d.status)}${d.title ? ' · ' + E(d.title) : ''}` : ''}. <a href="#" id="wp-skipv-on">Don’t verify it</a> if the app uses its own certificate.</span>`;
        const a = res.querySelector('#wp-skipv-on');
        if (a) a.onclick = ev => { ev.preventDefault(); setSkipV(true); body.querySelector('#wp-test').click(); };
        return;
      }
      res.className = 'wp-hint ' + (d.ok && d.status < 500 ? 'ok' : 'bad');
      res.innerHTML = d.ok ? `${icon(d.status < 500 ? 'check-circle' : 'x-circle', 13)}${httpCode(d.status)}${d.title ? ' · ' + E(d.title) : ''} · ${d.ms} ms` : `${icon('x-circle', 13)}${E(d.error)}`;
    };

    modal({ title: editing ? 'Edit ' + h.fqdn : 'Add web address', body, width: 600, buttons: [
      { label: 'Cancel' },
      { label: editing ? 'Save' : 'Add', cls: 'btn-primary', onClick: async (close, btn) => {
        const v = collect();
        if (!v.target.kind) { showFieldErrors(body, { data: { fields: [{ path: 'target', message: 'Choose what this address goes to' }] } }); return; }
        btn.disabled = true;
        const r = await postJob('POST', '/api/webproxy/hosts', v, (editing ? 'Saving ' : 'Adding ') + v.fqdn);
        btn.disabled = false;
        if (!r.ok) { showFieldErrors(body, r); return; }
        close();
      } },
    ] });
  }

  async function reloadThen(fn) { await loadStatus(); render(); fn(); }

  // ══ Page: Access & users ═══════════════════════════════════════════════
  function renderAccess(el) {
    const c = cfg(), admin = isAdmin();
    let html = topbar('Access & users');
    // Groups.
    html += `<div class="fw-card"><div class="fw-card-h">${icon('shield', 16)}<span class="fw-name">Access groups</span>
      ${info('Access groups', 'A group decides who may reach a web address. Its entries are read <b>top to bottom</b> and the <b>first one that matches</b> the visitor decides: <b>Allow</b> lets them in, <b>Basic Auth</b> asks for a proxy user in the browser’s prompt, <b>Login Screen</b> shows a sign-in page (optionally with a 2FA code), <b>Deny</b> refuses them. A visitor no entry matches is refused. Entries can be one IP address, a network (subnet), a country, your home networks or a Firewall group. Each web address uses one group.')}
      ${admin ? `<button class="fw-btn" id="wp-gnew">${icon('plus', 13)}New group</button>` : ''}</div>
      <table class="fw-table" style="margin-top:8px"><thead><tr><th>Group</th><th>Entries, in order</th><th>Used by</th><th></th></tr></thead><tbody>`;
    c.groups.forEach(g => {
      const used = c.hosts.filter(h => h.group === g.id).length;
      html += `<tr data-g="${E(g.id)}"><td>${groupPill(g.id)}${g.built_in ? ' <span class="wp-sub">built in</span>' : ''}</td>
        <td style="white-space:normal"><div class="wp-chain">${(g.entries || []).filter(e => !isV6(e)).map(e => `<span class="wp-act ${E(e.action)}" title="${E(ACTIONS[e.action] || e.action)}">${icon(ACT_ICON[e.action] || 'check', 11)}${E(entryText(e))}</span>`).join('<span class="wp-then">›</span>')}<span class="wp-then">›</span><span class="wp-act rest" title="A visitor no entry matches is refused">${icon('x', 11)}anyone else</span></div></td>
        <td>${used} address${used === 1 ? '' : 'es'}</td>
        <td style="text-align:right">${admin && !g.built_in ? `<button class="fw-icon-btn" data-act="edit">${icon('pencil', 13)}</button><button class="fw-icon-btn" data-act="del">${icon('trash', 13)}</button>` : ''}</td></tr>`;
    });
    html += '</tbody></table></div>';

    // Users + rights.
    const protectedHosts = c.hosts.filter(hostNeedsLogin);
    html += `<div class="fw-card"><div class="fw-card-h">${icon('user', 16)}<span class="fw-name">Proxy users</span>
      ${info('Proxy users', 'Logins for web addresses that require one (Basic Auth). They are <b>separate from ZNAS portal accounts</b>: a portal account opens nothing here, and a proxy user cannot sign in to the portal. Tick, per address, who may open it.')}
      ${admin ? `<button class="fw-btn" id="wp-unew">${icon('plus', 13)}New user</button>` : ''}</div>`;
    if (!c.users.length) {
      html += `<div class="fw-empty">No proxy users yet. ${protectedHosts.length ? '' : 'They are only needed for addresses whose access group has a <b>Basic Auth</b> or <b>Login Screen</b> entry.'}</div>`;
    } else {
      html += `<div style="overflow:auto;margin-top:8px"><table class="fw-table wp-matrix"><thead><tr><th>User</th>${protectedHosts.map(h => `<th title="${E(h.fqdn)}">${E(h.fqdn.split('.')[0])}</th>`).join('')}<th></th></tr></thead><tbody>`;
      c.users.forEach(u => {
        html += `<tr data-u="${E(u.username)}"><td><b>${E(u.username)}</b>${u.label ? ` <span class="wp-sub">${E(u.label)}</span>` : ''}${u.enabled ? '' : ' <span class="wp-pill">disabled</span>'}${u.require_2fa ? ` <span class="wp-pill" title="${u.totp_since && !u.totp_since.startsWith('0001') ? 'Authenticator app set up' : 'Set up at the next login'}">${icon('shield', 11)}2FA${u.totp_since && !u.totp_since.startsWith('0001') ? '' : ' (pending)'}</span>` : ''}</td>
          ${protectedHosts.map(h => `<td><input type="checkbox" class="wp-right" data-h="${E(h.id)}" ${(u.hosts || []).includes(h.id) ? 'checked' : ''} ${admin ? '' : 'disabled'}></td>`).join('')}
          <td style="text-align:right">${admin ? `<button class="fw-icon-btn" data-act="edit">${icon('pencil', 13)}</button><button class="fw-icon-btn" data-act="del">${icon('trash', 13)}</button>` : ''}</td></tr>`;
      });
      html += `</tbody></table></div>`;
      if (!protectedHosts.length) html += `<div class="wp-sub" style="margin-top:8px">No address asks for a login yet: add a <b>Basic Auth</b> or <b>Login Screen</b> entry to the access group of an address to see it here.</div>`;
      if (admin && protectedHosts.length) html += `<div style="margin-top:10px"><button class="fw-btn fw-apply fw-idle" id="wp-rights" disabled title="Tick or untick a box to change who may open what">${icon('save', 13)}Save access rights</button></div>`;
    }
    html += '</div>';
    if (c.hosts.some(hostLoginPage)) {
      html += `<div class="fw-card"><div class="fw-card-h">${icon('log-in', 16)}<span class="fw-name">Login screen sign-ins</span>
        ${info('Login screen sign-ins', 'Every attempt on a <b>Login Screen</b> of the last 7 days: who, from where, and the result. A <b>correct password with a wrong 2FA code</b> stands out: the password may be known to someone else (a notification can also be sent: Settings → Notifications → Network Event Subscriptions, <b>Correct password, wrong 2FA code</b>). Repeated failures from an address outside your home block it automatically (rules in the Web Proxy settings, gear → Automatic blocking).')}</div>
        <div id="wp-signins" style="margin-top:8px"><div class="wp-sub">Loading…</div></div></div>`;
    }
    el.innerHTML = html;
    if (el.querySelector('#wp-signins')) loadSignins(el.querySelector('#wp-signins'));

    const q = s => el.querySelector(s);
    if (q('#wp-gnew')) q('#wp-gnew').onclick = () => groupDialog(null);
    if (q('#wp-unew')) q('#wp-unew').onclick = () => userDialog(null);
    el.querySelectorAll('tr[data-g] [data-act]').forEach(b => b.onclick = () => {
      const g = cfg().groups.find(x => x.id === b.closest('tr').dataset.g);
      if (b.dataset.act === 'edit') groupDialog(g);
      else deleteGroup(g);
    });
    el.querySelectorAll('tr[data-u] [data-act]').forEach(b => b.onclick = () => {
      const u = cfg().users.find(x => x.username === b.closest('tr').dataset.u);
      if (b.dataset.act === 'edit') userDialog(u);
      else confirmBox('Delete proxy user', `<b>${E(u.username)}</b> will no longer be able to sign in to any address.`, 'Delete',
        () => postJob('DELETE', '/api/webproxy/users/' + encodeURIComponent(u.username), undefined, 'Removing ' + u.username), true);
    });
    // Grey while nothing changed; blue with the number of changes otherwise
    // (back to grey when every box is back where it was).
    el.querySelectorAll('.wp-right').forEach(cb => cb.onchange = () => {
      const s = q('#wp-rights');
      if (!s) return;
      const n = [...el.querySelectorAll('.wp-right')].filter(x => x.checked !== x.defaultChecked).length;
      s.disabled = n === 0;
      s.classList.toggle('fw-idle', n === 0);
      s.title = n ? '' : 'Tick or untick a box to change who may open what';
      s.innerHTML = `${icon('save', 13)}Save access rights${n ? ` <span class="fw-pill">${n} change${n === 1 ? '' : 's'}</span>` : ''}`;
    });
    if (q('#wp-rights')) q('#wp-rights').onclick = () => {
      const rights = {};
      el.querySelectorAll('tr[data-u]').forEach(tr => {
        const u = cfg().users.find(x => x.username === tr.dataset.u);
        const keep = (u.hosts || []).filter(id => !protectedHosts.some(h => h.id === id)); // rights on addresses not shown
        tr.querySelectorAll('.wp-right').forEach(cb => { if (cb.checked) keep.push(cb.dataset.h); });
        rights[u.username] = keep;
      });
      postJob('PUT', '/api/webproxy/rights', rights, 'Saving access rights');
    };
  }

  const LOGIN_RES = {
    ok: ['ok', 'check-circle', 'Signed in'], '2fa_setup': ['ok', 'shield', '2FA set up'], code_asked: ['info', 'key', 'Password OK, code asked'],
    bad_password: ['bad', 'x-circle', 'Wrong password'], unknown_user: ['bad', 'x-circle', 'Unknown user'],
    no_access: ['warn', 'alert-triangle', 'Password OK, no access to this address'], bad_2fa: ['warn', 'alert-triangle', 'Password OK, wrong 2FA code'],
    code_expired: ['info', 'clock', 'Code step expired'], throttled: ['bad', 'x-circle', 'Too many attempts'], logout: ['info', 'log-in', 'Signed out'],
  };
  async function loadSignins(box) {
    const r = await api('GET', '/api/webproxy/logins?days=7&limit=100');
    if (!r.ok) { box.innerHTML = `<div class="wp-hint bad">${E(errText(r))}</div>`; return; }
    const evs = (r.data && r.data.events) || [];
    if (!evs.length) { box.innerHTML = '<div class="fw-empty">No sign-in on a login screen in the last 7 days.</div>'; return; }
    const hostName = id => { const h = cfg().hosts.find(x => x.id === id); return h ? h.fqdn : id; };
    box.innerHTML = `<div style="overflow:auto"><table class="fw-table"><thead><tr><th>When</th><th>Result</th><th>User</th><th>From</th><th class="wp-hide-sm">Address</th></tr></thead><tbody>${evs.map(e => {
      const res = LOGIN_RES[e.r] || ['info', 'info', e.r];
      const from = e.local ? 'Home network' : [e.city, e.cc && !e.city ? countryName(e.cc) : '', e.org].filter(Boolean).join(' · ');
      return `<tr><td style="white-space:nowrap">${E(new Date(e.t).toLocaleString())}</td><td><span class="wp-res ${res[0]}">${icon(res[1], 11)}${E(res[2])}</span></td>
        <td>${E(e.user || '—')}</td><td><div>${E(e.ip)}</div><div class="wp-sub">${E(from)}</div></td><td class="wp-hide-sm">${E(hostName(e.h))}</td></tr>`;
    }).join('')}</tbody></table></div>`;
  }

  function countryName(cc) {
    const c = (countries || []).find(x => x.code === cc);
    return c ? (c.name || cc) : cc;
  }

  function deleteGroup(g) {
    const used = cfg().hosts.filter(h => h.group === g.id);
    if (!used.length) {
      confirmBox('Delete access group', `Delete <b>${E(g.name)}</b>?`, 'Delete', () => postJob('DELETE', '/api/webproxy/groups/' + encodeURIComponent(g.id), undefined, 'Removing ' + g.name), true);
      return;
    }
    const body = document.createElement('div');
    let moveTo = 'home';
    body.innerHTML = `<p style="font-size:13.5px">${used.length} address${used.length === 1 ? ' uses' : 'es use'} <b>${E(g.name)}</b>. Move ${used.length === 1 ? 'it' : 'them'} to:</p><div id="wp-mv"></div>`;
    picker(body.querySelector('#wp-mv'), cfg().groups.filter(x => x.id !== g.id).map(x => ({ value: x.id, label: x.name })), moveTo, v => { moveTo = v; });
    modal({ title: 'Delete access group', body, width: 440, buttons: [{ label: 'Cancel' }, { label: 'Delete', cls: 'btn-danger', onClick: (close) => {
      close(); postJob('DELETE', '/api/webproxy/groups/' + encodeURIComponent(g.id) + '?move_to=' + encodeURIComponent(moveTo), undefined, 'Removing ' + g.name);
    } }] });
  }

  const ACTIONS = { allow: 'Allow', auth: 'Basic Auth', form: 'Login Screen', deny: 'Deny' };
  const ACT_ICON = { allow: 'check', auth: 'key', form: 'log-in', deny: 'x' };
  // IPv4-only product: IPv6 ranges ("Internet" also stores ::/0) are kept
  // in the configuration but never shown.
  const isV6 = m => m.kind === 'subnet' && String(m.value || '').includes(':');
  function entryText(m) {
    return m.kind === 'lan' ? 'home networks' : m.kind === 'country' ? countryName(m.value) : m.kind === 'fwgroup' ? 'Firewall group ' + String(m.value).replace(/^auto:/, '')
      : m.value === '0.0.0.0/0' ? 'Internet' : (m.label ? m.label + ' (' + m.value + ')' : m.value);
  }

  async function groupDialog(g, done) {
    await loadCountries();
    const fr = await api('GET', '/api/webproxy/fwgroups');
    const fwGroups = fr.ok ? (fr.data || []) : [];
    const editing = !!g;
    g = g ? JSON.parse(JSON.stringify(g)) : { name: '', entries: [] };
    const all = (g.entries || []).map(e => ({ action: e.action || 'allow', kind: e.kind, value: e.value || '', label: e.label || '' }));
    const entries = all.filter(e => !isV6(e)), hidden6 = all.filter(isV6); // kept, not shown
    const body = document.createElement('div');
    body.innerHTML = `<div class="fw-field" data-path="name">${lab('Name', 'Group name', 'For example <b>Family</b> or <b>Canada signs in</b>.')}<input type="text" id="wp-gname" value="${E(g.name)}" maxlength="64"></div>
      <div class="fw-field" data-path="entries">${lab('Entries, read top to bottom', 'Entries', 'The <b>first entry that matches</b> a visitor decides: <b>Allow</b> lets them in; <b>Basic Auth</b> asks for a proxy user in the browser’s own sign-in prompt; <b>Login Screen</b> shows a sign-in page instead, which keeps the visitor signed in for a week and can ask for a two-step code (2FA, set per user); <b>Deny</b> refuses them. A visitor no entry matches is refused. One group uses either Basic Auth or Login Screen, not both. Proxy users are managed on this page.<br><br>Drag the ≡ handle to change the order: put the most specific entries (one IP) first and the broad ones (a country, the Internet) last. Example: <b>1.</b> your phone’s IP → Allow, <b>2.</b> Canada → Login Screen, <b>3.</b> anyone else is refused.<br><br>“My home networks” follows this NAS’s own networks automatically.')}
        <div class="wp-entries" id="wp-entries"></div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:10px">
          <button type="button" class="fw-btn" data-add="ip">${icon('plus', 12)}One IP</button>
          <button type="button" class="fw-btn" data-add="subnet">${icon('plus', 12)}Network</button>
          <button type="button" class="fw-btn" data-add="country">${icon('plus', 12)}Country</button>
          <button type="button" class="fw-btn" data-add="lan">${icon('plus', 12)}My home networks</button>
          <button type="button" class="fw-btn" data-add="internet">${icon('plus', 12)}Internet (everyone)</button>
          ${fwGroups.length ? `<button type="button" class="fw-btn" data-add="fwgroup">${icon('plus', 12)}Firewall group</button>` : ''}</div></div>
      <div class="fw-field">${lab('Test an IP', 'Test an IP', 'Type an address to see what this group does with it, and which entry decides. The entry is highlighted.')}
        <div style="display:flex;gap:6px"><input type="text" id="wp-gtest" placeholder="203.0.113.7" style="flex:1"><button type="button" class="fw-btn" id="wp-gtestb">Test</button></div>
        <div class="wp-hint" id="wp-gtestr"></div></div>`;
    const list = body.querySelector('#wp-entries');
    const kinds = [{ value: 'ip', label: 'One IP' }, { value: 'subnet', label: 'Network' }, { value: 'country', label: 'Country' }, { value: 'lan', label: 'Home networks' }]
      .concat(fwGroups.length ? [{ value: 'fwgroup', label: 'Firewall group' }] : []);
    const fwOpts = fwGroups.map(x => ({ value: x.id, label: x.name, hint: x.entries + ' entries' }));
    const ccOpts = (countries || []).map(c => ({ value: c.code, label: c.name + ' (' + c.code + ')' }));
    function draw() {
      list.innerHTML = '';
      entries.forEach((m, i) => {
        const row = document.createElement('div');
        row.className = 'wp-entry';
        row.dataset.i = i;
        row.dataset.path = 'entries[' + i + ']';
        row.innerHTML = `<div class="wp-handle" title="Drag to reorder">${icon('menu', 15)}</div><div class="wp-num">${i + 1}</div><div class="ws"></div><div class="wk"></div><div class="wv"></div><input type="text" class="wl" placeholder="Label (optional)" value="${E(m.label || '')}"><button type="button" class="fw-icon-btn" title="Remove">${icon('x', 12)}</button>`;
        const sg = row.querySelector('.ws');
        seg(sg, [{ value: 'allow', label: 'Allow' }, { value: 'auth', label: 'Basic Auth' }, { value: 'form', label: 'Login Screen' }, { value: 'deny', label: 'Deny' }], m.action, v => { m.action = v; paintSeg(sg); });
        paintSeg(sg);
        picker(row.querySelector('.wk'), kinds, m.kind, v => { m.kind = v; m.value = ''; draw(); });
        const wv = row.querySelector('.wv');
        if (m.kind === 'country') picker(wv, ccOpts, m.value, v => { m.value = v; }, { search: true, width: 260, placeholder: 'Choose a country' });
        else if (m.kind === 'fwgroup') picker(wv, fwOpts, m.value, v => { m.value = v; }, { search: true, width: 280, placeholder: 'Choose a Firewall group' });
        else if (m.kind === 'lan') wv.innerHTML = '<span class="wp-sub">' + E(((status && status.lan) || []).join(', ') || 'this NAS\'s networks') + '</span>';
        else { wv.innerHTML = `<input type="text" placeholder="${m.kind === 'ip' ? '203.0.113.7' : '198.51.100.0/24'}" value="${E(m.value || '')}" style="width:100%">`; wv.querySelector('input').oninput = e => { m.value = e.target.value.trim(); }; }
        row.querySelector('.wl').oninput = e => { m.label = e.target.value; };
        row.querySelector('button[title=Remove]').onclick = () => { entries.splice(i, 1); draw(); };
        dragRow(row);
        list.appendChild(row);
      });
      const rest = document.createElement('div');
      rest.className = 'wp-entry rest';
      rest.innerHTML = `<div></div><div class="wp-num">${icon('x', 12)}</div><div>${entries.length ? 'Anyone else: <b>refused</b>' : 'No entries yet: everyone is refused. Add who may come in.'}</div>`;
      list.appendChild(rest);
    }
    function paintSeg(sg) { sg.querySelectorAll('button').forEach(b => b.classList.add('act-' + b.dataset.v)); }
    // Reorder: drag the ≡ handle (mouse or finger). Rows move live; the
    // new order is read from the DOM when the finger lifts.
    function dragRow(row) {
      const h = row.querySelector('.wp-handle');
      h.onpointerdown = ev => {
        ev.preventDefault();
        row.classList.add('dragging');
        const move = e => {
          const rows = [...list.querySelectorAll('.wp-entry:not(.rest)')];
          for (const other of rows) {
            if (other === row) continue;
            const r = other.getBoundingClientRect(), mid = r.top + r.height / 2;
            const before = row.compareDocumentPosition(other) & Node.DOCUMENT_POSITION_PRECEDING;
            if (before && e.clientY < mid) { list.insertBefore(row, other); break; }
            if (!before && e.clientY > mid) { list.insertBefore(row, other.nextSibling); }
          }
        };
        // On the document: moving the row in the page drops a pointer capture.
        const up = () => {
          document.removeEventListener('pointermove', move); document.removeEventListener('pointerup', up); document.removeEventListener('pointercancel', up);
          row.classList.remove('dragging');
          const order = [...list.querySelectorAll('.wp-entry:not(.rest)')].map(r => entries[+r.dataset.i]);
          entries.splice(0, entries.length, ...order);
          draw();
        };
        document.addEventListener('pointermove', move); document.addEventListener('pointerup', up); document.addEventListener('pointercancel', up);
      };
    }
    draw();
    body.querySelectorAll('[data-add]').forEach(b => b.onclick = () => {
      const k = b.dataset.add;
      if (k === 'internet') { entries.push({ action: 'allow', kind: 'subnet', value: '0.0.0.0/0', label: 'Internet' }); }
      else entries.push({ action: 'allow', kind: k, value: '', label: '' });
      draw();
    });
    const collect = () => ({
      id: g.id || '', name: body.querySelector('#wp-gname').value.trim(),
      entries: entries.concat(hidden6).map(m => ({ action: m.action, kind: m.kind, value: m.value || '', label: m.label || '' })),
    });
    body.querySelector('#wp-gtestb').onclick = async () => {
      const r = await api('POST', '/api/webproxy/groups/test', { group: collect(), ip: body.querySelector('#wp-gtest').value.trim() });
      const out = body.querySelector('#wp-gtestr');
      list.querySelectorAll('.wp-entry.hit').forEach(x => x.classList.remove('hit'));
      if (!r.ok) { out.className = 'wp-hint bad'; out.textContent = errText(r); return; }
      const a = r.data.action, what = a === 'allow' ? 'Allowed' : a === 'auth' ? 'Basic Auth prompt' : a === 'form' ? 'Login screen' : 'Refused';
      out.className = 'wp-hint ' + (a === 'allow' ? 'ok' : a === 'auth' || a === 'form' ? '' : 'bad');
      out.style.color = a === 'auth' ? '#0a84ff' : a === 'form' ? '#bf5af2' : '';
      out.innerHTML = `${icon(a === 'allow' ? 'check-circle' : a === 'auth' ? 'key' : a === 'form' ? 'log-in' : 'x-circle', 13)}${what}: ${E(r.data.reason)}`;
      const hit = r.data.entry >= 0 ? list.querySelector(`.wp-entry[data-i="${r.data.entry}"]`) : list.querySelector('.wp-entry.rest');
      if (hit) hit.classList.add('hit');
    };
    modal({ title: editing ? 'Edit ' + g.name : 'New access group', body, width: 980, buttons: [
      { label: 'Cancel', onClick: close => { close(); if (done) done(null); } },
      { label: 'Save', cls: 'btn-primary', onClick: async (close, btn) => {
        btn.disabled = true;
        const v = collect();
        const r = await api('POST', '/api/webproxy/groups', v);
        btn.disabled = false;
        if (!r.ok) { showFieldErrors(body, r); return; }
        close();
        runJob(r.data.job_id, 'Saving ' + v.name);
        if (done) done(r.data.id);
      } },
    ] });
  }

  function genPassword() {
    const a = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const b = crypto.getRandomValues(new Uint8Array(20));
    return Array.from(b, x => a[x % a.length]).join('').replace(/(.{5})(?!$)/g, '$1-');
  }

  function userDialog(u) {
    const editing = !!u;
    u = u ? JSON.parse(JSON.stringify(u)) : { username: '', label: '', enabled: true, hosts: [] };
    const hosts = cfg().hosts.filter(hostNeedsLogin);
    const body = document.createElement('div');
    body.innerHTML = `<div class="fw-row2">
        <div class="fw-field" data-path="username">${lab('User name', 'User name', '2–32 lowercase letters, digits, dots, dashes or underscores. Independent of ZNAS portal accounts.')}
          <input type="text" id="wp-uname" value="${E(u.username)}" ${editing ? 'disabled' : ''} autocomplete="off" spellcheck="false"></div>
        <div class="fw-field">${lab('Description', 'Description', 'Who it is for, e.g. “Anna’s phone”.')}<input type="text" id="wp-ulabel" value="${E(u.label || '')}"></div></div>
      <div class="fw-field" data-path="password">${lab(editing ? 'New password (leave empty to keep)' : 'Password', 'Password', 'At least 12 characters. <b>Generate</b> makes a strong one: copy it now, it is not shown again.')}
        <div style="display:flex;gap:6px"><input type="text" id="wp-upw" autocomplete="new-password" spellcheck="false" style="flex:1;font-family:monospace"><button type="button" class="fw-btn" id="wp-ugen">${icon('sparkles', 13)}Generate</button><button type="button" class="fw-btn" id="wp-ucopy">${icon('copy', 13)}</button></div></div>
      <div class="fw-field" style="display:flex;align-items:center;gap:10px"><div id="wp-uen"></div><label style="margin:0">Enabled</label></div>
      <div class="fw-field" style="display:flex;align-items:flex-start;gap:10px"><div id="wp-u2fa" style="margin-top:1px"></div><div style="flex:1">
        ${lab('Require 2FA for login screen', 'Two-step verification', 'On the <b>Login Screen</b>, after a correct user name and password this user must also enter a 6-digit code from an authenticator app (Google Authenticator, Microsoft Authenticator, 1Password…).<br><br>At the first login after you turn this on, the login screen shows a QR code to set the app up; every later login asks for the code.<br><br>The <b>Basic Auth</b> prompt cannot ask for a code: addresses using it are not covered.')}
        <div class="wp-sub" id="wp-u2fa-st"></div></div>
        ${editing && u.totp_since && !u.totp_since.startsWith('0001') ? `<button type="button" class="fw-btn" id="wp-u2fa-reset">${icon('refresh-cw', 12)}Reset 2FA</button>` : ''}</div>
      <div class="fw-field">${lab('May open', 'May open', 'Addresses whose access group asks some visitors to sign in (a <b>Basic Auth</b> or <b>Login Screen</b> entry) that this user may open.')}
        ${hosts.length ? hosts.map(h => `<label style="display:flex;gap:8px;align-items:center;margin:4px 0;font-size:13px"><input type="checkbox" class="wp-uh" value="${E(h.id)}" ${(u.hosts || []).includes(h.id) ? 'checked' : ''}>${E(h.fqdn)}</label>`).join('') : '<div class="wp-sub">No address asks for a login yet.</div>'}</div>`;
    let en = u.enabled !== false, req2fa = !!u.require_2fa;
    toggle(body.querySelector('#wp-uen'), en, v => { en = v; });
    const enrolled = !!(u.totp_since && !u.totp_since.startsWith('0001'));
    const st2 = () => { body.querySelector('#wp-u2fa-st').textContent = enrolled ? `Authenticator app set up on ${new Date(u.totp_since).toLocaleDateString()}${req2fa ? '' : ' (not asked while this is off)'}` : (req2fa ? 'Not set up yet: the next login shows the QR code to set it up.' : ''); };
    toggle(body.querySelector('#wp-u2fa'), req2fa, v => { req2fa = v; st2(); });
    st2();
    const rs = body.querySelector('#wp-u2fa-reset');
    if (rs) rs.onclick = () => confirmBox('Reset 2FA of ' + u.username, `For a lost or replaced phone: <b>${E(u.username)}</b> is signed out everywhere, and the next login shows a new QR code to set up the authenticator app again.`, 'Reset 2FA', async () => {
      const r = await api('POST', '/api/webproxy/users/' + encodeURIComponent(u.username) + '/reset-2fa');
      if (!r.ok) { toast(errText(r), 'error'); return; }
      toast('2FA reset: set up again at the next login', 'success'); u.totp_since = ''; rs.remove(); reload();
    }, true);
    const pw = body.querySelector('#wp-upw');
    body.querySelector('#wp-ugen').onclick = () => { pw.value = genPassword(); };
    body.querySelector('#wp-ucopy').onclick = () => { if (pw.value && navigator.clipboard) navigator.clipboard.writeText(pw.value).then(() => toast('Password copied', 'success')); };
    if (!editing) pw.value = genPassword();
    modal({ title: editing ? 'Edit ' + u.username : 'New proxy user', body, width: 560, buttons: [
      { label: 'Cancel' },
      { label: 'Save', cls: 'btn-primary', onClick: async (close, btn) => {
        btn.disabled = true;
        const keep = (u.hosts || []).filter(id => !hosts.some(h => h.id === id));
        body.querySelectorAll('.wp-uh').forEach(cb => { if (cb.checked) keep.push(cb.value); });
        const v = { username: editing ? u.username : body.querySelector('#wp-uname').value.trim().toLowerCase(), label: body.querySelector('#wp-ulabel').value.trim(), enabled: en, hosts: keep, require_2fa: req2fa };
        if (pw.value) v.password = pw.value;
        const r = await api('POST', '/api/webproxy/users', v);
        btn.disabled = false;
        if (!r.ok) { showFieldErrors(body, r); return; }
        close(); runJob(r.data.job_id, 'Saving ' + v.username);
      } },
    ] });
  }

  // ══ Page: Domains & certificates ═══════════════════════════════════════
  function renderCerts(el) {
    const c = cfg(), s = status, admin = isAdmin();
    const a = c.acme || {};
    let html = topbar('Domains & certificates');
    html += `<div class="fw-card"><div class="fw-card-h">${icon('globe', 16)}<span class="fw-name">Domains</span>
      ${info('Domains', 'The names your web addresses live under. ZNAS proves it controls a domain to get free certificates: through your DNS provider’s API (works without opening any port, and gives one certificate for every name under the domain), or by answering on port 80 from the internet.')}
      ${admin ? `<button class="fw-btn" id="wp-dnew">${icon('plus', 13)}Add domain</button>` : ''}</div>`;
    if (!c.domains.length) html += '<div class="fw-empty">No domain yet.</div>';
    else {
      html += `<table class="fw-table" style="margin-top:8px"><thead><tr><th>Domain</th><th>Certificates by</th><th class="wp-hide-sm">Public ports</th><th></th></tr></thead><tbody>`;
      c.domains.forEach(d => {
        const how = d.challenge === 'dns01' ? `${E((s.providers || {})[d.dns_provider] || d.dns_provider)} DNS API${d.wildcard ? ' · wildcard' : ''}${d.challenge_alias ? `<div class="wp-sub">delegated to ${E(d.challenge_alias)}</div>` : ''}` : 'HTTP check on port 80';
        html += `<tr data-d="${E(d.name)}"><td><b>${E(d.name)}</b>${d.behind_cloudflare ? ' <span class="wp-pill">Cloudflare proxy</span>' : ''}</td><td>${how}</td>
          <td class="wp-hide-sm">${d.public_https_port ? 'HTTPS ' + d.public_https_port : '443'}${d.public_http_port ? ', HTTP ' + d.public_http_port : ''}</td>
          <td style="text-align:right">${admin ? `<button class="fw-icon-btn" data-act="edit">${icon('pencil', 13)}</button><button class="fw-icon-btn" data-act="del">${icon('trash', 13)}</button>` : ''}</td></tr>`;
      });
      html += '</tbody></table>';
    }
    html += '</div>';

    const certs = s.certs || [];
    html += `<div class="fw-card"><div class="fw-card-h">${icon('lock', 16)}<span class="fw-name">Certificates</span>
      ${info('Certificates', 'Issued and renewed automatically when a third of their lifetime is left. If a renewal fails, ZNAS retries with growing pauses (1 h, 2 h, 4 h… up to a day) to stay within the certificate authority’s limits.')}</div>`;
    if (!certs.length) html += '<div class="fw-empty">No certificate needed yet.</div>';
    else {
      html += `<table class="fw-table" style="margin-top:8px"><thead><tr><th></th><th>Names</th><th>Issued by</th><th>Valid until</th><th></th></tr></thead><tbody>`;
      certs.forEach(x => {
        const dl = daysLeft(x.not_after);
        const dot = x.running ? 'warn' : x.last_error ? 'bad' : dl === null ? 'warn' : dl < 14 ? 'warn' : 'ok';
        html += `<tr data-c="${E(x.name)}"><td><span class="wp-dot ${dot}"></span></td><td>${E(x.names.join(', '))}${x.portal ? `<div class="wp-sub">${icon('server', 11)} ZNAS portal of ${x.portal_local ? 'this server' : '<b>' + E(x.portal_server || 'a linked server') + '</b>'}${!x.portal_local && x.portal_fetched && !x.portal_fetched.startsWith('0001') ? ' · last taken ' + E(new Date(x.portal_fetched).toLocaleString()) : ''}</div>` : ''}
          ${(x.portal_users || []).map(u => `<div class="wp-sub">${icon('server', 11)} Also the ZNAS portal of ${u.local ? 'this server' : '<b>' + E(u.server || 'a linked server') + '</b>'} (${E(u.fqdn)})${!u.local && u.fetched && !u.fetched.startsWith('0001') ? ' · last taken ' + E(new Date(u.fetched).toLocaleString()) : ''}${admin ? ` <a href="#" data-unshare="${E(u.fqdn)}" data-srv="${E(u.local ? 'This server' : (u.server || 'That server'))}" style="color:var(--text-3)">stop</a>` : ''}</div>`).join('')}
          ${x.last_error ? `<div class="wp-hint bad" style="white-space:normal;align-items:flex-start">${icon('alert-triangle', 12)}<span>${E(x.last_error)}${x.next_try && !x.next_try.startsWith('0001') ? ' · next try ' + new Date(x.next_try).toLocaleString() : ''}</span></div>` : ''}</td>
          <td>${E(x.issuer || '—')}</td><td>${dl === null ? (x.running ? 'Requesting…' : '—') : `${fmtDate(x.not_after)} <span class="wp-sub">(${dl} days)</span>`}</td>
          <td style="text-align:right;white-space:nowrap">${admin ? `<button class="fw-btn" data-act="renew">${icon('refresh-cw', 12)}${dl === null ? 'Request' : 'Renew now'}</button>${x.portal ? ` <button class="fw-icon-btn" data-act="unportal" title="Stop renewing">${icon('trash', 13)}</button>` : ''}` : ''}</td></tr>`;
      });
      html += '</tbody></table>';
    }
    html += '</div>';

    html += `<details class="fw-card"><summary style="cursor:pointer"><b>Certificate authority</b></summary>
      <div style="margin-top:12px">
      <div class="fw-row2"><div class="fw-field" data-path="acme_email">${lab('Contact e-mail (optional)', 'Contact e-mail', 'The certificate authority may write here about problems with your certificates. Not shared with anyone else.')}<input type="email" id="wp-mail" value="${E(a.email || '')}" ${admin ? '' : 'disabled'}></div>
      <div class="fw-field" style="display:flex;align-items:center;gap:10px;margin-top:18px"><div id="wp-stg"></div>${lab('Test certificates (staging)', 'Staging', 'Uses Let’s Encrypt’s test service: certificates are <b>not trusted by browsers</b>, but there are no rate limits. For trying a setup out.')}</div></div>
      <div class="fw-field" data-path="acme_directory">${lab('Certificate authority address (advanced)', 'Custom certificate authority', 'Leave empty for Let’s Encrypt. Enter an ACME directory URL to use another authority, for example a step-ca server at home.')}<input type="text" id="wp-dir" value="${E(a.directory || '')}" placeholder="https://acme-v02.api.letsencrypt.org/directory" ${admin ? '' : 'disabled'}></div>
      <div class="fw-field">${lab('Trusted root for that authority (PEM, advanced)', 'Custom root', 'Only for a private authority whose own HTTPS certificate is not publicly trusted.')}<textarea id="wp-roots" rows="3" style="width:100%;font-family:monospace;font-size:11px" ${admin ? '' : 'disabled'}>${E(a.roots_pem || '')}</textarea></div>
      ${admin ? `<div style="display:flex;gap:8px;flex-wrap:wrap"><button class="fw-btn" id="wp-acme-save">${icon('save', 13)}Save</button></div>` : ''}
      </div></details>`;
    el.innerHTML = html;

    const q = s2 => el.querySelector(s2);
    let staging = !!a.staging;
    if (q('#wp-stg')) toggle(q('#wp-stg'), staging, v => { staging = v; });
    if (q('#wp-dnew')) q('#wp-dnew').onclick = () => domainDialog(null);
    el.querySelectorAll('tr[data-d] [data-act]').forEach(b => b.onclick = () => {
      const d = cfg().domains.find(x => x.name === b.closest('tr').dataset.d);
      if (b.dataset.act === 'edit') domainDialog(d);
      else confirmBox('Remove domain', `Remove <b>${E(d.name)}</b>? Addresses under it must be deleted first.`, 'Remove',
        () => postJob('DELETE', '/api/webproxy/domains/' + encodeURIComponent(d.name), undefined, 'Removing ' + d.name).then(r => { if (!r.ok) toast(errText(r), 'error'); }), true);
    });
    el.querySelectorAll('tr[data-c] [data-act=unportal]').forEach(b => b.onclick = () => {
      const x = (status.certs || []).find(c => c.name === b.closest('tr').dataset.c);
      if (!x) return;
      confirmBox('Stop renewing', `<b>${E(x.names[0])}</b> will no longer be renewed. ${x.portal_local ? 'This server' : E(x.portal_server || 'That server')} keeps using it until it expires, unless another certificate is chosen in its Settings → Security.`, 'Stop renewing',
        async () => { const r = await api('DELETE', '/api/webproxy/portal-certs/' + encodeURIComponent(x.names[0])); if (!r.ok) toast(errText(r), 'error'); reload(); }, true);
    });
    el.querySelectorAll('tr[data-c] [data-unshare]').forEach(a2 => a2.onclick = ev => {
      ev.preventDefault();
      const fq = a2.dataset.unshare;
      confirmBox('Stop sharing', `The portal certificate for <b>${E(fq)}</b> will no longer be kept up to date. ${E(a2.dataset.srv)} keeps using the current one until it expires, unless another certificate is chosen in its Settings → Security.`, 'Stop',
        async () => { const r = await api('DELETE', '/api/webproxy/portal-certs/' + encodeURIComponent(fq)); if (!r.ok) toast(errText(r), 'error'); reload(); }, true);
    });
    el.querySelectorAll('tr[data-c] [data-act=renew]').forEach(b => b.onclick = () => {
      const n = b.closest('tr').dataset.c;
      postJob('POST', '/api/webproxy/certs/' + encodeURIComponent(n) + '/renew', undefined, 'Certificate ' + n).then(r => { if (!r.ok) toast(errText(r), 'error'); });
    });
    if (q('#wp-acme-save')) q('#wp-acme-save').onclick = async () => {
      const r = await postJob('PUT', '/api/webproxy/settings', { acme_email: q('#wp-mail').value.trim(), acme_staging: staging, acme_directory: q('#wp-dir').value.trim(), acme_roots_pem: q('#wp-roots').value.trim() }, 'Saving certificate authority');
      if (!r.ok) toast(errText(r), 'error');
    };
  }

  // ── Domain dialog ──────────────────────────────────────────────────────
  function domainDialog(d) {
    const editing = !!d;
    d = d ? JSON.parse(JSON.stringify(d)) : { name: '', challenge: 'dns01', dns_provider: 'duckdns', wildcard: true };
    const provs = Object.entries((status && status.providers) || {}).map(([k, v]) => ({ value: k, label: v }));
    const body = document.createElement('div');
    body.innerHTML = `
      <div class="fw-field" data-path="name">${lab('Domain', 'Domain', 'A name you own (for example <b>home.example.com</b>) or a free DuckDNS name such as <b>myhome.duckdns.org</b>. Your web addresses will be <b>something.' + E(d.name || 'your-domain') + '</b>.')}
        <input type="text" id="wp-dname" value="${E(d.name)}" placeholder="myhome.duckdns.org" ${editing ? 'disabled' : ''} spellcheck="false"></div>
      <div class="fw-field">${lab('How ZNAS proves it owns the domain', 'Proof of ownership', '<b>DNS provider API</b> (recommended): ZNAS adds a temporary record through your provider. Works even if nothing is open to the internet, and one certificate covers every address under the domain.<br><br><b>Open port 80</b>: the certificate authority connects to this NAS from the internet. Needs port 80 forwarded to the NAS; one certificate per address.')}
        <div id="wp-dch"></div></div>
      <div id="wp-dns-part">
        <div class="fw-field" style="display:flex;align-items:center;gap:10px"><div id="wp-dal"></div>${lab('My DNS host has no API (No-IP, GoDaddy, Namecheap…)', 'Delegate the DNS check', 'For a domain you own whose DNS host offers no API for ZNAS to use. You add <b>one CNAME record</b> there, once; it points the check to a name at a provider ZNAS can write, for example a free <b>DuckDNS</b> or <b>deSEC</b> name. Let’s Encrypt follows it, so certificates (wildcard included) are then issued and renewed automatically.')}</div>
        <div id="wp-dal-part">
          <div class="fw-field" data-path="challenge_alias">${lab('Delegate the check to', 'Delegation name', 'A name you control at the provider chosen below, outside this domain. With DuckDNS: one of your duckdns.org names (create a spare one, e.g. <b>myhome-acme.duckdns.org</b>).')}
            <input type="text" id="wp-dalias" value="${E(d.challenge_alias || '')}" placeholder="myhome-acme.duckdns.org" spellcheck="false"></div>
          <div class="wp-hint" id="wp-dal-how" style="white-space:normal;align-items:flex-start;margin-bottom:10px"></div>
        </div>
        <div class="fw-row2"><div class="fw-field" data-path="dns_provider"><span id="wp-dprov-lab">${lab('DNS provider', 'DNS provider', 'Where the domain’s DNS is hosted. DuckDNS names always use DuckDNS.')}</span><div id="wp-dprov"></div></div>
        <div class="fw-field" data-path="credentials" id="wp-dcreds"></div></div>
        <div class="wp-testrow" style="display:flex;gap:8px;align-items:center"><button type="button" class="fw-btn" id="wp-dtest">${icon('zap', 13)}Test token</button><span class="wp-hint" id="wp-dtestr" style="margin:0"></span></div>
      </div>
      <div id="wp-http-part" class="wp-sub" style="font-size:12.5px;margin-top:4px"></div>
      <details class="wp-adv" ${d.public_https_port || d.public_http_port || d.behind_cloudflare ? 'open' : ''}><summary>Advanced</summary>
        <div class="fw-row2">
          <div class="fw-field" data-path="public_https_port">${lab('Public HTTPS port', 'Public HTTPS port', 'Only when your router forwards a port other than 443 to the NAS (for example when the internet provider blocks 443). Links and redirects then include it, e.g. <b>https://photos.example.com:9443</b>.')}<input type="number" id="wp-dpp" min="1" max="65535" placeholder="443" value="${d.public_https_port || ''}"></div>
          <div class="fw-field" data-path="public_http_port">${lab('Public HTTP port', 'Public HTTP port', 'The port forwarded to the NAS’s port 80, if not 80. Note: the HTTP proof of ownership always needs the real port 80.')}<input type="number" id="wp-dph" min="1" max="65535" placeholder="80" value="${d.public_http_port || ''}"></div></div>
        <div class="fw-field" style="display:flex;align-items:center;gap:10px"><div id="wp-dcf"></div>${lab('Behind Cloudflare’s proxy (orange cloud)', 'Cloudflare proxy', 'Turn on if Cloudflare proxies this domain. ZNAS then reads the real visitor address that Cloudflare forwards (only from Cloudflare’s own addresses), so access groups and the access report see real visitors.')}</div>
        <div class="fw-field" style="display:flex;align-items:center;gap:10px"><div id="wp-dcfo"></div>${lab('Refuse visitors that bypass Cloudflare', 'Cloudflare only', 'Only accept connections coming from Cloudflare for this domain.')}</div>
      </details>`;
    let challenge = d.challenge, prov = d.dns_provider || 'duckdns', cf = !!d.behind_cloudflare, cfo = !!d.cloudflare_only, delegate = !!d.challenge_alias;
    const nameIn = body.querySelector('#wp-dname');
    const parts = () => {
      body.querySelector('#wp-dns-part').style.display = challenge === 'dns01' ? '' : 'none';
      body.querySelector('#wp-http-part').innerHTML = challenge === 'http01' ? `${icon('info', 13)} Forward port <b>80</b> (and 443 for visitors) from your router to this NAS. ${status && status.container && status.container.ip ? 'The proxy answers at ' + E(status.container.ip) + '.' : ''}` : '';
    };
    seg(body.querySelector('#wp-dch'), [{ value: 'dns01', label: 'DNS provider API (recommended)' }, { value: 'http01', label: 'Open port 80' }], challenge, v => { challenge = v; parts(); });
    // Credential fields per provider. Stored encrypted on this NAS; they
    // never go into the proxy container. Empty when editing = keep saved.
    const CRED = {
      duckdns: [['token', 'Token', 'The token at the top of your duckdns.org page.']],
      cloudflare: [['token', 'API token', 'An API token with permission <i>Zone → DNS → Edit</i> for this zone (My Profile → API Tokens).']],
      desec: [['token', 'API token', 'A token from your deSEC account page.']],
      gandi: [['token', 'Personal Access Token', 'From your Gandi account: Personal Access Tokens, with permission to manage the domain\u2019s technical configuration.']],
      porkbun: [['api_key', 'API key', 'Porkbun → Account → API Access. Also turn on <i>API Access</i> for this domain in Domain Management.'], ['secret_key', 'Secret API key', '']],
      digitalocean: [['token', 'Personal access token', 'DigitalOcean → API → Tokens, with write scope.']],
      hetzner: [['token', 'API token', 'Hetzner Console → the project holding the DNS zone → Security → API tokens, Read & Write.']],
      route53: [['access_key', 'Access key ID', 'An IAM user allowed route53:ListHostedZonesByName, ListResourceRecordSets and ChangeResourceRecordSets.'], ['secret_key', 'Secret access key', '']],
      dynu: [['api_key', 'API key', 'Dynu Control Panel → API Credentials.']],
      linode: [['token', 'Personal access token', 'Linode (Akamai) Cloud Manager → API Tokens, Domains: Read/Write.']],
      vultr: [['token', 'API key', 'Vultr → Account → API. Allow this NAS’s public address in its access control.']],
      ovh: [['endpoint', 'Region (ovh-eu, ovh-ca, ovh-us)', 'Where your OVH account lives. Default: ovh-eu.'], ['application_key', 'Application key', 'Create the keys at the OVH token page with GET/POST/DELETE rights on /domain/zone/*.'], ['application_secret', 'Application secret', ''], ['consumer_key', 'Consumer key', '']],
      rfc2136: [['server', 'DNS server', 'Address of your DNS server, e.g. 192.168.2.10 or ns1.example.com:53.'], ['zone', 'Zone', 'The zone the server is authoritative for, e.g. home.example.com.'], ['key_name', 'TSIG key name', 'The key allowed to update the zone (BIND: key "name" in named.conf).'], ['key_secret', 'TSIG secret (base64)', ''], ['algorithm', 'Algorithm', 'hmac-sha256 (default), hmac-sha512 or hmac-sha1.']],
    };
    const secretField = k => /token|secret|key$/.test(k) && k !== 'key_name' && k !== 'access_key';
    function drawCreds() {
      const box = body.querySelector('#wp-dcreds');
      box.innerHTML = (CRED[prov] || []).map(([k, label, help], i) => `<div style="margin-bottom:8px">${help ? lab(label, label, help) : `<label>${E(label)}</label>`}
        <input type="${secretField(k) ? 'password' : 'text'}" data-cred="${k}" placeholder="${editing ? '(unchanged)' : (k === 'algorithm' ? 'hmac-sha256' : k === 'endpoint' ? 'ovh-eu' : '')}" autocomplete="off" spellcheck="false"></div>`).join('');
    }
    const pp = picker(body.querySelector('#wp-dprov'), provs, prov, v => { prov = v; drawCreds(); });
    drawCreds();
    const aliasIn = body.querySelector('#wp-dalias');
    const drawDelegate = () => {
      body.querySelector('#wp-dal-part').style.display = delegate ? '' : 'none';
      body.querySelector('#wp-dprov-lab').innerHTML = delegate
        ? lab('DNS provider of that name', 'DNS provider', 'The provider holding the delegation name. ZNAS writes the temporary record there.')
        : lab('DNS provider', 'DNS provider', 'Where the domain’s DNS is hosted. DuckDNS names always use DuckDNS.');
      const dom = (editing ? d.name : nameIn.value.trim().toLowerCase()) || 'your-domain';
      const al = aliasIn.value.trim().toLowerCase().replace(/\.$/, '') || 'the delegation name';
      body.querySelector('#wp-dal-how').innerHTML = `${icon('info', 13)}<span style="flex:1;min-width:0">At your DNS host (for No-IP: <i>Manage DNS</i> of the domain), create this record once:
        <span style="display:grid;grid-template-columns:minmax(0,1.3fr) auto minmax(0,1fr);gap:2px 14px;margin:6px 0;max-width:100%;box-sizing:border-box;padding:8px 10px;border:1px solid var(--border);border-radius:6px;background:var(--bg-2, rgba(127,127,127,.06));font-family:monospace;font-size:12px;overflow-x:auto">
          <span style="color:var(--text-3)">Name</span><span style="color:var(--text-3)">Type</span><span style="color:var(--text-3)">Points to</span>
          <span style="user-select:all;overflow-wrap:anywhere">_acme-challenge.${E(dom)}</span><span>CNAME</span><span style="user-select:all;overflow-wrap:anywhere">${E(al)}</span></span>
        Some hosts want only the first part of the name (<code>_acme-challenge</code>, or <code>_acme-challenge.sub</code>). Addresses two levels down (like a.b.${E(dom)}) need the same record for their own name.</span>`;
    };
    toggle(body.querySelector('#wp-dal'), delegate, v => { delegate = v; if (v && !d.challenge_alias && prov !== 'duckdns' && prov !== 'desec') { prov = 'duckdns'; pp.set('duckdns'); drawCreds(); } drawDelegate(); });
    aliasIn.oninput = drawDelegate;
    nameIn.oninput = () => { if (!delegate && /\.duckdns\.org$/i.test(nameIn.value.trim()) && prov !== 'duckdns') { prov = 'duckdns'; pp.set('duckdns'); drawCreds(); } drawDelegate(); };
    drawDelegate();
    toggle(body.querySelector('#wp-dcf'), cf, v => { cf = v; });
    toggle(body.querySelector('#wp-dcfo'), cfo, v => { cfo = v; });
    parts();
    const collect = () => {
      const v = Object.assign({}, d, {
        name: (editing ? d.name : nameIn.value.trim().toLowerCase().replace(/\.$/, '')),
        challenge, dns_provider: challenge === 'dns01' ? prov : '', wildcard: challenge === 'dns01',
        challenge_alias: challenge === 'dns01' && delegate ? aliasIn.value.trim().toLowerCase().replace(/\.$/, '') : '',
        public_https_port: +body.querySelector('#wp-dpp').value || 0, public_http_port: +body.querySelector('#wp-dph').value || 0,
        behind_cloudflare: cf, cloudflare_only: cf && cfo,
      });
      const creds = {};
      body.querySelectorAll('[data-cred]').forEach(i => { if (i.value.trim()) creds[i.dataset.cred] = i.value.trim(); });
      if (Object.keys(creds).length) v.credentials = creds;
      return v;
    };
    body.querySelector('#wp-dtest').onclick = async () => {
      const out = body.querySelector('#wp-dtestr');
      out.className = 'wp-hint'; out.textContent = 'Testing…';
      const r = await api('POST', '/api/webproxy/domains/test', collect());
      out.className = 'wp-hint ' + (r.ok ? 'ok' : 'bad');
      out.innerHTML = `${icon(r.ok ? 'check-circle' : 'x-circle', 13)}${E(r.ok ? r.data.message : errText(r))}`;
    };
    modal({ title: editing ? 'Edit ' + d.name : 'Add your domain', body, width: 600, buttons: [
      { label: 'Cancel' },
      { label: 'Save', cls: 'btn-primary', onClick: async (close, btn) => {
        btn.disabled = true;
        const v = collect();
        const r = await api('POST', '/api/webproxy/domains', v);
        btn.disabled = false;
        if (!r.ok) { showFieldErrors(body, r); return; }
        close(); runJob(r.data.job_id, 'Saving ' + v.name);
      } },
    ] });
  }
})();
