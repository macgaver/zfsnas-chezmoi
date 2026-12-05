/*
 * ZNAS Web Proxy — Access report (page wp-report): who accessed what, from
 * where, with which device. Registers with webproxy.js (wpRegisterPage).
 * Map: the Firewall's world outline (/static/vendor/world-110m.json).
 */
(function () {
  'use strict';
  if (typeof window.wpRegisterPage !== 'function') return;

  const R = { range: '24h', host: '', hideLocal: false, proto: 'https', tab: 'who', q: '', offset: 0, sum: null, visits: null, bans: null, hosts: [], live: [], liveSince: 0, liveTimer: null };
  let H = null; // helpers from webproxy.js
  let el = null;

  const fmtN = n => { n = Number(n || 0); return n >= 1e6 ? (n / 1e6).toFixed(1) + 'M' : n >= 1e3 ? (n / 1e3).toFixed(1) + 'k' : String(n); };
  const fmtB = b => { b = Number(b || 0); const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; } return (i ? b.toFixed(1) : b) + ' ' + u[i]; };
  const fmtT = iso => { const d = new Date(iso); return d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }); };
  const ago = iso => { const s = (Date.now() - new Date(iso)) / 1000; return s < 90 ? 'now' : s < 3600 ? Math.round(s / 60) + ' min ago' : s < 86400 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' d ago'; };
  const netName = n => ({ isp: 'Internet provider', mobile: 'Mobile network', hosting: 'Data center', tor: 'Tor', home: 'Home network' })[n] || n || '';
  const decName = d => ({ allowed: 'Allowed', group: 'Not in the access group', group_deny: 'Denied by the access group', banned: 'Blocked (auto-ban)', reputation: 'Bad reputation', not_cloudflare: 'Bypassed Cloudflare', unknown_host: 'Unknown name (probe)', redirect: 'Redirected to HTTPS', acme: 'Certificate check', cert_pending: 'Waiting for certificate', no_target: 'Target offline' })[d] || d;

  // ── map (Natural Earth projection, same as Traffic & GeoMap) ────────────
  const W = 960, MH = 470, SCALE = 175, TX = W / 2, TY = MH / 2 + 20;
  function projNE(lon, lat) {
    const l = Math.max(-180, Math.min(180, lon)) * Math.PI / 180, p = Math.max(-89.9, Math.min(89.9, lat)) * Math.PI / 180;
    const p2 = p * p, p4 = p2 * p2;
    const x = l * (0.8707 - 0.131979 * p2 + p4 * (-0.013791 + p4 * (0.003971 * p2 - 0.001529 * p4)));
    const y = p * (1.007226 + p2 * (0.015085 + p4 * (-0.044475 + 0.028874 * p2 - 0.005916 * p4)));
    return [TX + SCALE * x, TY - SCALE * y];
  }
  let land = null;
  async function loadLand() {
    if (land) return land;
    try {
      const topo = await (await fetch('/static/vendor/world-110m.json', { credentials: 'same-origin' })).json();
      const [sx, sy] = topo.transform.scale, [tx, ty] = topo.transform.translate;
      const arcs = topo.arcs.map(a => { let x = 0, y = 0; return a.map(([dx, dy]) => { x += dx; y += dy; return [x * sx + tx, y * sy + ty]; }); });
      const ring = idx => {
        let pts = [];
        idx.forEach(i => { const a = i < 0 ? arcs[~i].slice().reverse() : arcs[i]; pts = pts.concat(pts.length ? a.slice(1) : a); });
        for (let k = 1; k < pts.length; k++) { while (pts[k][0] - pts[k - 1][0] > 180) pts[k] = [pts[k][0] - 360, pts[k][1]]; while (pts[k][0] - pts[k - 1][0] < -180) pts[k] = [pts[k][0] + 360, pts[k][1]]; }
        return 'M' + pts.map(p => projNE(p[0], p[1]).map(v => v.toFixed(1)).join(',')).join('L') + 'Z';
      };
      land = topo.objects.countries.geometries.map(g => {
        const polys = g.type === 'Polygon' ? [g.arcs] : (g.type === 'MultiPolygon' ? g.arcs : []);
        return polys.map(p => p.map(ring).join('')).join('');
      });
    } catch (_) { land = []; }
    return land;
  }
  function mapSVG() {
    const pts = ((R.sum && R.sum.top && R.sum.top.geo) || []).map(r => {
      const [ll, place] = r.key.split('|'); const [lat, lon] = ll.split(',').map(Number);
      return { lat, lon, place, req: r.req, blocked: r.blocked };
    });
    const max = Math.max(1, ...pts.map(p => p.req));
    const dots = pts.map(p => {
      const [x, y] = projNE(p.lon, p.lat), r = 2.5 + 11 * Math.sqrt(p.req / max);
      const col = p.blocked > p.req / 2 ? '#ff453a' : '#64d2ff';
      return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${r.toFixed(1)}" fill="${col}" fill-opacity=".55" stroke="${col}" stroke-width="1"><title>${H.E(p.place)} · ${fmtN(p.req)} requests${p.blocked ? ' · ' + fmtN(p.blocked) + ' blocked' : ''}</title></circle>`;
    }).join('');
    return `<svg viewBox="0 0 ${W} ${MH}" style="width:100%;height:auto;display:block" preserveAspectRatio="xMidYMid meet">
      <g>${(land || []).map(d => `<path class="fw-land" d="${d}"/>`).join('')}</g><g>${dots}</g></svg>
      ${pts.length ? '' : '<div class="wp-sub" style="text-align:center;margin-top:-30px;position:relative">No internet visitors in this period (home-network visits are not on the map).</div>'}`;
  }

  // ── data ────────────────────────────────────────────────────────────────
  function qs(extra) {
    const p = new URLSearchParams({ range: R.range, host: R.host });
    if (R.hideLocal) p.set('hide_local', '1');
    if (R.proto) p.set('proto', R.proto);
    Object.entries(extra || {}).forEach(([k, v]) => p.set(k, v));
    return p.toString();
  }
  async function loadAll() {
    const [s, v, st, b] = await Promise.all([
      H.api('GET', '/api/webproxy/report/summary?' + qs()),
      H.api('GET', '/api/webproxy/report/visits?' + qs({ q: R.q, offset: R.offset, limit: 50 })),
      H.api('GET', '/api/webproxy/status'),
      H.api('GET', '/api/webproxy/bans?ended=7'),
      loadLand(),
    ]);
    if (s.ok) R.sum = s.data;
    if (v.ok) R.visits = v.data;
    if (st.ok) R.hosts = (st.data.config.hosts || []).map(h => ({ value: h.id, label: h.fqdn }));
    if (st.ok) R.settings = st.data.config.settings || {};
    if (b.ok) { R.bans = (b.data && b.data.active) || []; R.ended = (b.data && b.data.ended) || []; }
  }

  // ── render ──────────────────────────────────────────────────────────────
  function kpis() {
    const s = R.sum || {};
    const errPct = s.req ? Math.round(100 * s.errors / s.req) : 0;
    const k = (l, v, d, c) => `<div class="fw-kpi"><div class="fw-kpi-bar" style="background:${c}"></div><div class="fw-kpi-l">${l}</div><div class="fw-kpi-v">${v}</div><div class="fw-kpi-d">${d}</div></div>`;
    return `<div class="fw-kpis">
      ${k('Requests', fmtN(s.req), `${s.open_visits || 0} visit${s.open_visits === 1 ? '' : 's'} going on now`, 'var(--fw-in, #64d2ff)')}
      ${k('Visitors', fmtN(s.visitors), `${s.countries || 0} countr${s.countries === 1 ? 'y' : 'ies'}`, 'var(--accent-2, #0a84ff)')}
      ${k('Data', fmtB(s.out), `sent · ${fmtB(s.in)} received`, 'var(--fw-out, #bf5af2)')}
      ${k('Blocked', fmtN(s.blocked), `${errPct}% of requests were errors`, 'var(--fw-blk, #ff453a)')}
    </div>`;
  }
  function chart() {
    const pts = (R.sum && R.sum.series) || [];
    if (!pts.length) return '<div class="fw-empty">No requests in this period.</div>';
    const w = 900, h = 120, max = Math.max(1, ...pts.map(p => p.req)), bw = w / pts.length;
    const bars = pts.map((p, i) => {
      const hh = (h - 14) * p.req / max, hb = (h - 14) * p.blocked / max;
      const t = new Date(p.t);
      const label = R.range === '24h' ? t.toLocaleTimeString(undefined, { hour: '2-digit' }) : t.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
      return `<g><rect x="${(i * bw + 1).toFixed(1)}" y="${(h - 14 - hh).toFixed(1)}" width="${Math.max(1, bw - 2).toFixed(1)}" height="${hh.toFixed(1)}" fill="#64d2ff" fill-opacity=".7"/>
        ${hb > 0 ? `<rect x="${(i * bw + 1).toFixed(1)}" y="${(h - 14 - hb).toFixed(1)}" width="${Math.max(1, bw - 2).toFixed(1)}" height="${hb.toFixed(1)}" fill="#ff453a" fill-opacity=".8"/>` : ''}
        <title>${H.E(label)}: ${fmtN(p.req)} requests, ${fmtN(p.blocked)} blocked, ${fmtN(p.errors)} errors</title></g>`;
    }).join('');
    return `<svg viewBox="0 0 ${w} ${h}" style="width:100%;height:120px" preserveAspectRatio="none">${bars}</svg>
      <div class="wp-sub" style="display:flex;justify-content:space-between"><span>${H.E(fmtT(pts[0].t))}</span><span><span style="color:#64d2ff">■</span> requests &nbsp;<span style="color:#ff453a">■</span> blocked</span><span>now</span></div>`;
  }
  function topTable(dim, title, fmtKey) {
    const rows = ((R.sum && R.sum.top) || {})[dim] || [];
    if (!rows.length) return `<div class="fw-card"><div class="fw-card-h"><span class="fw-name">${title}</span></div><div class="fw-empty" style="padding:12px">—</div></div>`;
    const max = Math.max(1, ...rows.map(r => r.req));
    return `<div class="fw-card"><div class="fw-card-h"><span class="fw-name">${title}</span></div><table class="fw-table fw-dense" style="margin-top:6px"><tbody>
      ${rows.slice(0, 10).map(r => `<tr><td style="max-width:260px;overflow:hidden;text-overflow:ellipsis" title="${H.E(r.key)}">${fmtKey ? fmtKey(r.key) : H.E(r.key)}</td>
        <td style="width:40%"><div style="height:6px;border-radius:3px;background:#64d2ff;opacity:.6;width:${(100 * r.req / max).toFixed(0)}%"></div></td>
        <td style="text-align:right">${fmtN(r.req)}</td>${r.blocked ? `<td style="color:#ff453a;text-align:right">${fmtN(r.blocked)} blk</td>` : '<td></td>'}</tr>`).join('')}
      </tbody></table></div>`;
  }
  function visitsTable() {
    const v = R.visits || { visits: [], total: 0 };
    let h = `<div class="fw-card" style="padding:0;overflow:auto"><table class="fw-table"><thead><tr>
      <th>When</th><th>Where</th><th>Network</th><th>Device</th><th>Who</th><th>Addresses</th><th style="text-align:right">Requests</th><th style="text-align:right" class="wp-hide-sm">Data</th><th></th></tr></thead><tbody>`;
    if (!v.visits.length) h += '<tr><td colspan="9" class="fw-empty">No visits match.</td></tr>';
    v.visits.forEach((x, i) => {
      const place = x.local ? 'Home network' : [x.city, x.cc].filter(Boolean).join(', ') || x.country || '—';
      const bad = x.blocked || x.failed;
      h += `<tr data-i="${i}" style="cursor:pointer">
        <td>${x.open ? '<span class="wp-dot ok" title="Going on now"></span> ' : ''}${H.E(fmtT(x.end))}<div class="wp-sub">${H.E(ago(x.end))}</div></td>
        <td>${H.E(place)}${(x.rep || []).length ? ` <span class="wp-pill" style="color:#ff453a" title="${H.E(x.rep.join(', '))}">listed</span>` : ''}</td>
        <td style="white-space:normal;max-width:220px">${H.E(x.org || '')}<div class="wp-sub">${H.E(netName(x.local ? 'home' : x.net))}</div></td>
        <td>${H.E(x.device || 'unknown')}</td>
        <td>${x.label ? `<span class="wp-pill home">${H.E(x.label)}</span> ` : ''}${x.user ? H.E(x.user) : ''}${!x.label && !x.user ? `<span class="fw-mono">${H.E(x.ip)}</span>` : ''}</td>
        <td style="white-space:normal">${H.E((x.hosts || []).map(id => (R.hosts.find(o => o.value === id) || {}).label || (id === '-' ? '(unknown name)' : id)).join(', '))}${x.http ? ` <span class="wp-pill" title="${x.http === x.req ? 'Only plain HTTP (port 80)' : x.http + ' of ' + x.req + ' requests over plain HTTP (port 80)'}">${x.http === x.req ? 'HTTP only' : 'HTTP ' + fmtN(x.http)}</span>` : ''}</td>
        <td style="text-align:right">${fmtN(x.req)}${bad ? `<div style="color:#ff453a;font-size:11px">${x.failed ? x.failed + ' failed login' + (x.failed > 1 ? 's' : '') : ''}${x.blocked ? (x.failed ? ' · ' : '') + x.blocked + ' blocked' : ''}</div>` : ''}</td>
        <td style="text-align:right" class="wp-hide-sm">↓${fmtB(x.out)}<div class="wp-sub">↑${fmtB(x.in)}</div></td>
        <td>${H.icon('chevron-right', 13)}</td></tr>`;
    });
    h += '</tbody></table></div>';
    if (v.total > 50) {
      h += `<div style="display:flex;gap:8px;align-items:center;justify-content:center;margin-top:8px">
        <button class="fw-btn" id="wpr-prev" ${R.offset === 0 ? 'disabled' : ''}>Previous</button>
        <span class="wp-sub">${R.offset + 1}–${Math.min(R.offset + 50, v.total)} of ${v.total}</span>
        <button class="fw-btn" id="wpr-next" ${R.offset + 50 >= v.total ? 'disabled' : ''}>Next</button></div>`;
    }
    return h;
  }
  // "Today 14:05" / "Thu 09:12" for the ended blocks.
  function fmtWhen(t) {
    const d = new Date(t), now = new Date();
    const hm = d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
    return d.toDateString() === now.toDateString() ? 'today ' + hm : d.toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short' }) + ' ' + hm;
  }
  // The automatic-blocking rule as set in the Web Proxy settings.
  function autoBlockText() {
    const s = R.settings || {};
    if (s.auto_block_off) return 'Automatic blocking is <b>off</b> (Web Proxy settings, gear). Only the addresses you block by hand are blocked.';
    const dur = m => m === -1 ? 'until lifted by hand' : m % 1440 === 0 ? (m / 1440) + (m === 1440 ? ' day' : ' days') : m % 60 === 0 ? (m / 60) + (m === 60 ? ' hour' : ' hours') : m + ' minutes';
    const first = s.block_minutes || 60, max = s.block_max_minutes || 10080;
    let t = `An address reaching an internet web address with <b>${s.block_logins || 10} failed logins</b> or <b>${s.block_errors || 50} refused or missing pages</b> within 10 minutes is blocked `;
    if (first === -1) t += '<b>until you lift the block</b>.';
    else if (s.block_no_doubling || max <= first) t += `for <b>${dur(first)}</b>.`;
    else t += `for <b>${dur(first)}</b>, twice as long on each repeat (up to ${dur(max)}).`;
    return t + ' Home-network addresses are never blocked automatically. Change these rules in the Web Proxy settings (gear).';
  }
  function blockedTab() {
    const admin = H.isAdmin();
    let h = '<div class="wp-steps" style="grid-template-columns:repeat(auto-fit,minmax(300px,1fr))">';
    h += topTable('decision', 'Why requests were refused', k => H.E(decName(k)));
    h += `<div class="fw-card"><div class="fw-card-h">${H.icon('shield', 15)}<span class="fw-name">Blocked addresses</span>
      ${H.info('Automatic blocking', autoBlockText())}</div>
      <div class="wp-sub" style="margin-top:4px">${R.settings && R.settings.auto_block_off ? 'Automatic blocking is <b>off</b>.' : 'Automatic blocking is on.'} Change it in the Web Proxy settings (gear).</div>
      ${admin ? `<div style="display:flex;gap:6px;margin-top:8px"><input type="text" id="wpr-banip" placeholder="Block an address: 203.0.113.9" style="flex:1"><button class="fw-btn" id="wpr-ban">Block</button></div>` : ''}
      <table class="fw-table fw-dense" style="margin-top:8px"><tbody>
      ${(R.bans || []).length ? R.bans.map(b => `<tr><td class="fw-mono">${H.E(b.ip)}</td><td style="white-space:normal">${H.E(b.reason)}${b.count > 1 ? ` <span class="wp-sub">(${b.count}× )</span>` : ''}</td>
        <td>${b.manual || new Date(b.until) - Date.now() > 300 * 86400000 ? 'until lifted' : 'until ' + H.E(fmtWhen(b.until))}</td>
        <td>${admin ? `<button class="fw-icon-btn" data-unban="${H.E(b.ip)}" title="Unblock">${H.icon('x', 12)}</button>` : ''}</td></tr>`).join('') : '<tr><td class="fw-empty">No address is blocked right now.</td></tr>'}
      </tbody></table>
      ${(R.ended || []).length ? `<div class="wp-sub" style="margin-top:12px;font-weight:600">Ended in the last 7 days</div>
      <table class="fw-table fw-dense" style="margin-top:4px"><tbody>
      ${R.ended.map(b => `<tr><td class="fw-mono">${H.E(b.ip)}</td><td style="white-space:normal">${H.E(b.reason)}${b.count > 1 ? ` <span class="wp-sub">(${b.count}× )</span>` : ''}</td>
        <td class="wp-sub" title="Blocked ${H.E(new Date(b.at).toLocaleString())}">ended ${H.E(fmtWhen(b.until))}</td>
        <td>${admin ? `<button class="fw-icon-btn" data-reban="${H.E(b.ip)}" title="Block again (until lifted by hand)">${H.icon('shield', 12)}</button>` : ''}</td></tr>`).join('')}
      </tbody></table>` : ''}</div>`;
    h += topTable('net', 'Kinds of networks', k => H.E(netName(k)));
    h += '</div>';
    return h;
  }
  function liveTab() {
    const rows = R.live.slice(-100).reverse();
    const what = [R.host ? (R.hosts.find(o => o.value === R.host) || {}).label || R.host : '', R.hideLocal ? 'home network hidden' : '', { https: 'HTTPS only', http: 'HTTP only' }[R.proto] || ''].filter(Boolean);
    return `<div class="fw-card" style="padding:0;overflow:auto"><table class="fw-table fw-dense"><thead><tr><th>Time</th><th>Address</th><th>Visitor</th><th>Request</th><th>Status</th><th>Decision</th></tr></thead><tbody>
      ${rows.length ? rows.map(e => `<tr><td>${H.E(new Date(e.t).toLocaleTimeString())}</td><td>${H.E(e.n || e.h)}</td>
        <td>${H.E(e.loc ? 'home' : [e.ci, e.cc].filter(Boolean).join(', '))} <span class="fw-mono">${H.E(e.ip)}</span>${e.lbl ? ` <span class="wp-pill home">${H.E(e.lbl)}</span>` : ''}<div class="wp-sub">${H.E([e.dev, e.sw].filter(Boolean).join(' · '))}${e.usr ? ' · ' + H.E(e.usr) : ''}</div></td>
        <td class="fw-mono" style="max-width:280px;overflow:hidden;text-overflow:ellipsis">${e.tls ? '' : '<span class="wp-pill" title="Plain HTTP (port 80)">HTTP</span> '}${H.E((e.m || '') + ' ' + (e.u || ''))}</td>
        <td style="color:${e.s >= 400 ? '#ff453a' : 'inherit'}">${window.wpHttpCode ? window.wpHttpCode(e.s) : e.s}</td><td>${H.E(decName(e.d))}</td></tr>`).join('') : '<tr><td colspan="6" class="fw-empty">Waiting for requests…</td></tr>'}
      </tbody></table></div>${what.length ? `<div class="wp-sub" style="margin-top:6px">Showing: ${H.E(what.join(' · '))}</div>` : ''}`;
  }

  function render() {
    if (!el) return;
    const tabs = [['who', 'Who'], ['where', 'Where & how'], ['blocked', 'Blocked'], ['live', 'Live']];
    let h = `<div class="fw-topbar"><h2>Access report</h2><span class="fw-sp"></span>
      <div id="wpr-host" style="min-width:220px"></div><div id="wpr-range"></div>
      <label class="wp-sub" style="display:flex;align-items:center;gap:6px;cursor:pointer"><input type="checkbox" id="wpr-hl" ${R.hideLocal ? 'checked' : ''}>Hide my home network</label>
      <div id="wpr-proto" style="min-width:150px" title="HTTPS (port 443) or plain HTTP (port 80): redirects, certificate checks, scanners"></div>
      <a class="fw-btn" href="/api/webproxy/report/export?${H.E(qs({ q: R.q }))}">${H.icon('download', 13)}CSV</a></div>`;
    h += kpis();
    h += `<div class="wp-steps" style="grid-template-columns:repeat(auto-fit,minmax(380px,1fr))"><div class="fw-card">${chart()}</div><div class="fw-card" style="padding:6px">${mapSVG()}</div></div>`;
    h += `<div class="fw-tabs">${tabs.map(([k, l]) => `<button class="fw-tab${R.tab === k ? ' on' : ''}" data-tab="${k}" style="${R.tab === k ? 'background:var(--surface2);color:var(--text)' : ''}">${l}</button>`).join('')}</div>`;
    if (R.tab === 'who') {
      h += `<div style="display:flex;gap:8px"><input type="text" class="fw-search" id="wpr-q" placeholder="Search address, city, provider, device, user…" value="${H.E(R.q)}" style="flex:1"></div>` + visitsTable();
    } else if (R.tab === 'where') {
      h += `<div class="wp-steps" style="grid-template-columns:repeat(auto-fit,minmax(300px,1fr))">
        ${topTable('country', 'Countries', k => H.E(k === 'LAN' ? 'Home network' : k))}${topTable('city', 'Cities')}
        ${topTable('asn', 'Networks (providers)')}${topTable('device', 'Devices & apps')}
        ${topTable('user', 'Proxy users')}${topTable('path', 'Most requested pages')}</div>`;
    } else if (R.tab === 'blocked') h += blockedTab();
    else h += liveTab();
    el.innerHTML = h;

    const hostOpts = [{ value: '', label: 'All web addresses' }].concat(R.hosts);
    H.picker(el.querySelector('#wpr-host'), hostOpts, R.host, v => { R.host = v; R.offset = 0; filtersChanged(); });
    H.seg(el.querySelector('#wpr-range'), [{ value: '24h', label: '24 h' }, { value: '7d', label: '7 days' }, { value: '30d', label: '30 days' }, { value: '90d', label: '90 days' }], R.range, v => { R.range = v; R.offset = 0; refresh(); });
    el.querySelector('#wpr-hl').onchange = e => { R.hideLocal = e.target.checked; R.offset = 0; filtersChanged(); };
    H.picker(el.querySelector('#wpr-proto'), [{ value: 'https', label: 'HTTPS-only logs' }, { value: 'http', label: 'HTTP-only logs' }, { value: '', label: 'All logs' }],
      R.proto, v => { R.proto = v; R.offset = 0; filtersChanged(); });
    el.querySelectorAll('[data-tab]').forEach(b => b.onclick = () => { R.tab = b.dataset.tab; setLive(R.tab === 'live'); render(); });
    const q = el.querySelector('#wpr-q');
    if (q) { let t = 0; q.oninput = () => { clearTimeout(t); t = setTimeout(() => { R.q = q.value.trim(); R.offset = 0; refresh(true); }, 350); }; }
    el.querySelectorAll('tr[data-i]').forEach(tr => tr.onclick = () => visitDetail(R.visits.visits[+tr.dataset.i]));
    const pv = el.querySelector('#wpr-prev'), nx = el.querySelector('#wpr-next');
    if (pv) pv.onclick = () => { R.offset = Math.max(0, R.offset - 50); refresh(); };
    if (nx) nx.onclick = () => { R.offset += 50; refresh(); };
    const bb = el.querySelector('#wpr-ban');
    if (bb) bb.onclick = async () => {
      const ip = el.querySelector('#wpr-banip').value.trim();
      const r = await H.api('POST', '/api/webproxy/bans', { ip });
      if (!r.ok) { H.toast((r.data && r.data.error) || 'Failed', 'error'); return; }
      H.toast(ip + ' blocked (applied within 15 seconds)', 'success'); refresh();
    };
    el.querySelectorAll('[data-reban]').forEach(b => b.onclick = async () => {
      const r = await H.api('POST', '/api/webproxy/bans', { ip: b.dataset.reban, reason: 'blocked again by hand' });
      if (!r.ok) H.toast((r.data && r.data.error) || 'Could not block', 'error');
      await refresh();
    });
    el.querySelectorAll('[data-unban]').forEach(b => b.onclick = async () => {
      await H.api('DELETE', '/api/webproxy/bans/' + encodeURIComponent(b.dataset.unban));
      H.toast(b.dataset.unban + ' unblocked', 'success'); refresh();
    });
  }

  // A filter changed: the Live list starts again with the new filters.
  function filtersChanged() {
    R.live = []; R.liveSince = 0;
    if (R.liveTimer) setLive(true);
    refresh();
  }

  async function refresh(keepFocus) {
    await loadAll();
    const focus = keepFocus && document.activeElement && document.activeElement.id === 'wpr-q';
    const pos = focus ? document.activeElement.selectionStart : 0;
    render();
    if (focus) { const q = el.querySelector('#wpr-q'); if (q) { q.focus(); q.setSelectionRange(pos, pos); } }
  }

  // ── visit detail ────────────────────────────────────────────────────────
  async function visitDetail(v) {
    const p = new URLSearchParams({ ip: v.ip, from: v.start, to: v.end });
    const [r, lr] = await Promise.all([H.api('GET', '/api/webproxy/report/requests?' + p), H.api('GET', '/api/webproxy/labels')]);
    const evs = r.ok ? r.data : [];
    const labels = lr.ok ? lr.data : {};
    const place = v.local ? 'Home network' : [v.city, v.country].filter(Boolean).join(', ');
    const body = document.createElement('div');
    body.innerHTML = `<div class="fw-row2" style="font-size:13px">
        <div><div class="wp-k">Visitor</div><div class="fw-mono" style="font-size:14px">${H.E(v.ip)}</div><div>${H.E(place)}</div><div class="wp-sub">${H.E(v.org || '')} ${v.asn ? '· AS' + v.asn : ''} · ${H.E(netName(v.local ? 'home' : v.net))}</div></div>
        <div><div class="wp-k">Device</div><div>${H.E(v.device || 'unknown')}</div><div class="wp-sub">${v.user ? 'Proxy user: ' + H.E(v.user) : 'No proxy login'}</div>
          ${(v.rep || []).length ? `<div class="wp-hint bad">${H.icon('alert-triangle', 12)}On reputation lists: ${H.E(v.rep.join(', '))}</div>` : ''}</div></div>
      <div class="wp-sub" style="margin:10px 0">${H.E(fmtT(v.start))} → ${H.E(fmtT(v.end))} · ${fmtN(v.req)} requests · ↓${fmtB(v.out)} ↑${fmtB(v.in)}</div>
      ${H.isAdmin() ? `<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:10px">
        <input type="text" id="wpv-label" placeholder="Label as known, e.g. Anna's phone" value="${H.E(labels[v.ip] || '')}" style="flex:1;min-width:180px">
        <button class="fw-btn" id="wpv-save">${H.icon('tag', 13)}Save label</button>
        ${v.local ? '' : `<button class="fw-btn" id="wpv-ban" style="color:#ff453a">${H.icon('shield', 13)}Block this address</button>`}</div>` : ''}
      <div style="max-height:320px;overflow:auto"><table class="fw-table fw-dense"><thead><tr><th>Time</th><th>Request</th><th>Status</th><th>Size</th><th>Decision</th></tr></thead><tbody>
        ${evs.length ? evs.map(e => `<tr><td>${H.E(new Date(e.t).toLocaleTimeString())}</td><td class="fw-mono" style="max-width:300px;overflow:hidden;text-overflow:ellipsis" title="${H.E(e.u || '')}">${H.E((e.m || '') + ' ' + (e.n || '') + (e.u || ''))}</td>
          <td style="color:${e.s >= 400 ? '#ff453a' : 'inherit'}">${window.wpHttpCode ? window.wpHttpCode(e.s) : e.s}</td><td>${fmtB(e.o)}</td><td>${H.E(decName(e.d))}</td></tr>`).join('') : '<tr><td colspan="5" class="fw-empty">Request details are kept for the retention period only.</td></tr>'}
      </tbody></table></div>`;
    const m = H.modal({ title: 'Visit', body, width: 760, buttons: [{ label: 'Close' }] });
    const sv = body.querySelector('#wpv-save');
    if (sv) sv.onclick = async () => {
      const r2 = await H.api('PUT', '/api/webproxy/labels', { key: v.ip, label: body.querySelector('#wpv-label').value.trim() });
      H.toast(r2.ok ? 'Saved: new visits from this address show the label' : ((r2.data && r2.data.error) || 'Failed'), r2.ok ? 'success' : 'error');
    };
    const bn = body.querySelector('#wpv-ban');
    if (bn) bn.onclick = async () => {
      const r2 = await H.api('POST', '/api/webproxy/bans', { ip: v.ip, reason: 'blocked from the access report' });
      H.toast(r2.ok ? v.ip + ' blocked (applied within 15 seconds)' : ((r2.data && r2.data.error) || 'Failed'), r2.ok ? 'success' : 'error');
      if (r2.ok) { m.close(); refresh(); }
    };
  }

  // ── live ────────────────────────────────────────────────────────────────
  function setLive(on) {
    clearInterval(R.liveTimer); R.liveTimer = null;
    if (!on) return;
    const tick = async () => {
      if (!el || !document.body.contains(el) || document.getElementById('page-wp-report').classList.contains('hidden')) { setLive(false); return; }
      const asked = qs({ since: R.liveSince });
      const r = await H.api('GET', '/api/webproxy/report/live?' + asked);
      if (asked !== qs({ since: R.liveSince })) return; // filters changed meanwhile
      if (r.ok && r.data.length) {
        R.live = R.live.concat(r.data).slice(-300);
        R.liveSince = new Date(r.data[r.data.length - 1].t).getTime();
        if (R.tab === 'live' && !document.hidden) render();
      }
    };
    tick();
    R.liveTimer = setInterval(tick, 2000);
  }

  window.wpRegisterPage('wp-report', {
    title: 'Access report',
    show(root, helpers) {
      H = helpers; el = root;
      el.innerHTML = '<div class="fw-topbar"><h2>Access report</h2></div><div class="fw-empty">Loading…</div>';
      refresh();
      setLive(R.tab === 'live');
    },
  });
})();
