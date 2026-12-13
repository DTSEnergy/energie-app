// Energiedisplay, telefoon-app: ECO, airco en CV bedienen via ntfy.sh, versleuteld (AES-256-GCM).
// De sleutel komt uit de QR-code van het display (Beheer > Telefoon-app) en blijft alleen op deze telefoon.
'use strict';

const NTFY = 'https://ntfy.sh';
const HELLO_MS = 60000;            // zolang de app open is: elke minuut "hallo", dan blijft het display standen sturen
const STALE_S = 60;                // stand ouder dan dit: waarschuwing
const AC_DEBOUNCE_MS = 1500;       // + en - van de airco: na 1,5 s rust versturen (een bericht in plaats van elke tik)
const TD_DEBOUNCE_MS = 2500;       // CV: na 2,5 s rust

// ---------- base64url ----------
function b64uEncode(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64uDecode(str) {
  if (!/^[A-Za-z0-9_-]*$/.test(str)) throw new Error('geen base64url');
  let s = str.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ---------- versleutelen: base64url(iv 12 | versleuteld | tag 16), aad scheidt de richtingen ----------
async function importKey(raw, cryptoObj) {
  return (cryptoObj || crypto).subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}
async function seal(key, aad, text, cryptoObj) {
  const c = cryptoObj || crypto;
  const iv = c.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await c.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(aad), tagLength: 128 }, key, new TextEncoder().encode(text)));
  const all = new Uint8Array(12 + ct.length);
  all.set(iv, 0); all.set(ct, 12);
  return b64uEncode(all);
}
async function open_(key, aad, b64, cryptoObj) {
  const c = cryptoObj || crypto;
  const all = b64uDecode(b64);
  if (all.length < 12 + 16 + 1) throw new Error('te kort');
  const pt = await c.subtle.decrypt({ name: 'AES-GCM', iv: all.slice(0, 12), additionalData: new TextEncoder().encode(aad), tagLength: 128 }, key, all.slice(12));
  return new TextDecoder().decode(pt);
}

// Koppelgegevens uit het adres (#k=...&c=...&s=...)
function parsePairing(hash) {
  const h = (hash || '').replace(/^#/, '');
  const p = {};
  for (const part of h.split('&')) { const i = part.indexOf('='); if (i > 0) p[part.slice(0, i)] = part.slice(i + 1); }
  if (!p.k || !p.c || !p.s) return null;
  if (!/^dts-c-[a-z0-9]{10,20}$/.test(p.c) || !/^dts-s-[a-z0-9]{10,20}$/.test(p.s)) return null;
  let k;
  try { k = b64uDecode(p.k); } catch (e) { return null; }
  if (k.length !== 32) return null;
  return { k: p.k, c: p.c, s: p.s };
}

if (typeof module !== 'undefined') module.exports = { b64uEncode, b64uDecode, importKey, seal, open_, parsePairing };

// =====================================================================
//  App (alleen in de browser)
// =====================================================================
if (typeof window !== 'undefined' && typeof document !== 'undefined') (function () {
  const $ = id => document.getElementById(id);
  // Kleuren van het display (de stand komt via 16-bit kleuren binnen: terug naar het palet)
  const PAL = { BG: '#0E1116', TILE: '#1A1F27', TILE2: '#232A35', TEXT: '#FFFFFF', MUTED: '#8A93A3', SUN: '#FFC83D', HOUSE: '#4DA3FF',
                IMPORT: '#FF6B6B', EXPORT: '#3DDC84', BOOST: '#FF8A3D', COOL: '#4DD0E1', GREY: '#5C6470', VC_BG: '#18263A', BS_BG: '#3A2618' };
  const palList = Object.values(PAL).map(h => [h, parseInt(h.slice(1, 3), 16), parseInt(h.slice(3, 5), 16), parseInt(h.slice(5, 7), 16)]);
  function col(c) {
    if (typeof c !== 'string' || !/^#[0-9A-Fa-f]{6}$/.test(c)) return PAL.TEXT;
    const r = parseInt(c.slice(1, 3), 16), g = parseInt(c.slice(3, 5), 16), b = parseInt(c.slice(5, 7), 16);
    let best = c, bd = 1e9;
    for (const [h, R, G, B] of palList) { const d = Math.abs(r - R) + Math.abs(g - G) + Math.abs(b - B); if (d < bd) { bd = d; best = h; } }
    return bd <= 24 ? best : c;
  }

  let pair = null, key = null, st = null, stAt = 0, lastN = 0, helloTimer = null, es = null, pollTimer = null, lastMsgTime = 0;
  const seenIds = [];
  let acPend = null, acPendTimer = null, tdPend = null, tdPendTimer = null, busyUntil = 0;

  // ---------- koppelen ----------
  function loadPairing() {
    const fromHash = parsePairing(location.hash);
    if (fromHash) {
      try { localStorage.setItem('dts-app', JSON.stringify(fromHash)); } catch (e) {}
      return fromHash;
    }
    try { const p = JSON.parse(localStorage.getItem('dts-app') || 'null'); if (p && parsePairing('#k=' + p.k + '&c=' + p.c + '&s=' + p.s)) return p; } catch (e) {}
    return null;
  }

  // ---------- versturen ----------
  async function send(c, a, b, f, t) {
    if (!key) return false;
    let n = Date.now();
    if (n <= lastN) n = lastN + 1;
    lastN = n;
    const body = JSON.stringify({ n, c, a: a | 0, b: b | 0, f: f || 0, t: t || 0 });
    try {
      const msg = await seal(key, 'dts1c', body);
      const r = await fetch(NTFY + '/' + pair.c, { method: 'POST', body: msg });
      if (r.status === 429) { toast('ntfy: te veel berichten vandaag, probeer het later'); return false; }
      if (!r.ok) { toast('Versturen mislukt (' + r.status + ')'); return false; }
      return true;
    } catch (e) { toast('Geen verbinding'); return false; }
  }
  function cmd(c, a, b, f, t) {
    busyUntil = Date.now() + 20000;
    render();
    send(c, a, b, f, t).then(ok => { if (ok) toast('Verstuurd, het display voert het uit'); else { busyUntil = 0; render(); } });
  }

  // ---------- ontvangen ----------
  async function handle(m) {
    if (!m || m.event !== 'message' || m.topic !== pair.s) return;
    if (seenIds.includes(m.id)) return;
    seenIds.push(m.id); if (seenIds.length > 20) seenIds.shift();
    if (m.time > lastMsgTime) lastMsgTime = m.time;
    try {
      const js = JSON.parse(await open_(key, 'dts1s', m.message));
      if (!js || js.v !== 1) return;
      if (st && js.t < st.t) return;                       // oudere stand
      st = js; stAt = Date.now(); busyUntil = 0;
      if (st.lim) stopHello();
      render();
    } catch (e) { /* niet van dit display of beschadigd */ }
  }
  async function pollOnce(since) {
    try {
      const r = await fetch(NTFY + '/' + pair.s + '/json?poll=1&since=' + since);
      if (!r.ok) return;
      const lines = (await r.text()).split('\n');
      for (const l of lines) { if (!l.trim()) continue; try { await handle(JSON.parse(l)); } catch (e) {} }
    } catch (e) {}
  }
  function subscribe() {
    if (es) { es.close(); es = null; }
    try {
      es = new EventSource(NTFY + '/' + pair.s + '/sse' + (lastMsgTime ? '?since=' + lastMsgTime : ''));
      es.onmessage = ev => { try { handle(JSON.parse(ev.data)); } catch (e) {} };
      es.onerror = () => {};                                // de browser verbindt vanzelf opnieuw
    } catch (e) { es = null; }
    // Reserve: elke 15 s ook even kijken (als de open verbinding stilvalt)
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = setInterval(() => { if (document.visibilityState === 'visible') pollOnce(lastMsgTime ? lastMsgTime : '2m'); }, 15000);
  }

  // ---------- hallo: zolang de app zichtbaar is ----------
  function startHello() {
    if (st && st.lim) return;
    send('hi', 1);                                          // net geopend: meteen een stand
    if (helloTimer) clearInterval(helloTimer);
    helloTimer = setInterval(() => { if (document.visibilityState === 'visible' && !(st && st.lim)) send('hi', 0); }, HELLO_MS);
  }
  function stopHello() { if (helloTimer) { clearInterval(helloTimer); helloTimer = null; } }

  // ---------- weergave ----------
  function setLbl(el, o) {
    if (!el) return;
    if (!o) { el.textContent = '--'; return; }
    el.textContent = o.t;
    el.style.color = col(o.c);
    el.style.visibility = o.v ? 'visible' : 'hidden';
  }
  function setBtn(el, o) {
    if (!el || !o) return;
    const l = el.querySelector('span') || el;
    l.textContent = o.t;
    el.style.background = col(o.bg);
    l.style.color = col(o.c);
    el.style.display = o.v ? '' : 'none';
  }
  function fmtT(v) { return isFinite(v) ? v.toFixed(1).replace('.', ',') + ' °C' : '--'; }
  function render() {
    const has = !!st;
    $('main').style.display = has ? '' : 'none';
    $('wait').style.display = has ? 'none' : '';
    if (!has) return;
    const age = Math.max(0, Math.round(Date.now() / 1000 - st.t));
    const stale = age > STALE_S;
    $('upd').textContent = stale ? 'geen verse gegevens, laatst ' + ago(age) : 'bijgewerkt ' + ago(age);
    $('upd').style.color = stale ? PAL.IMPORT : PAL.MUTED;
    $('busy').style.display = Date.now() < busyUntil ? '' : 'none';
    $('lim').style.display = st.lim ? '' : 'none';
    setLbl($('eco'), st.eco);
    // randen om de actieve bron (zoals op het display)
    $('acBox').style.outline = st.acb && st.acb.w ? '3px solid ' + col(st.acb.c) : 'none';
    $('tdBox').style.outline = st.tdb && st.tdb.w ? '3px solid ' + col(st.tdb.c) : 'none';
    // airco
    const a = st.ac || {};
    setLbl($('acSt'), a.st);
    setLbl($('acRoom'), a.room);
    setLbl($('acOut'), a.out);
    setLbl($('acCost'), a.cost);
    if (acPend !== null) { $('acSet').textContent = fmtT(acPend); $('acSet').style.color = PAL.TEXT; }
    else setLbl($('acSet'), a.set);
    setBtn($('acPw'), a.pw);
    const ms = $('acModes');
    const mk = JSON.stringify(a.m || []);
    if (ms.dataset.k !== mk) { ms.dataset.k = mk; ms.innerHTML = ''; for (const m of (a.m || [])) {
      if (!m.v) continue;
      const b = document.createElement('button');
      b.className = 'btn mode';
      const s = document.createElement('span'); s.textContent = m.t; b.appendChild(s);
      b.style.background = col(m.bg); s.style.color = col(m.c);
      b.onclick = () => { if (st.raw.acOk) cmd('ac', 2, m.id, 1); };
      ms.appendChild(b);
    } }
    const acOk = st.raw && st.raw.acOk;
    for (const id of ['acMinus', 'acPlus', 'acPw']) $(id).classList.toggle('off', !acOk);
    // CV
    const t = st.td || {};
    const tdOk = st.raw && st.raw.tdOk;
    $('tdVals').style.display = tdOk ? '' : 'none';
    $('tdMsg').style.display = tdOk ? 'none' : '';
    if (!tdOk) setLbl($('tdMsg'), t.msg);
    setLbl($('tdRoom'), t.room);
    setLbl($('tdMode'), t.mode);
    setLbl($('tdCost'), t.cost);
    setLbl($('tdHeat'), t.heat);
    if (tdPend !== null) { $('tdSet').textContent = fmtT(tdPend); $('tdSet').style.color = PAL.TEXT; }
    else setLbl($('tdSet'), t.set);
    setBtn($('tdSch'), t.sch);
    setBtn($('tdOff'), t.off);
    // rondjes ECO, Boost, Vakantie
    const nodes = st.n || [];
    ['nEco', 'nBs', 'nVc'].forEach((id, i) => {
      const n = nodes[i]; const el = $(id); if (!n) return;
      el.style.borderColor = col(n.bc);
      el.style.background = col(n.bg);
      el.querySelector('.ic').style.backgroundColor = col(n.ic);
      setLbl(el.querySelector('.top'), n.top);
      const sub = el.querySelector('.sub');
      setLbl(sub, n.sub);
      sub.style.display = n.sub.v ? '' : 'none';
      el.classList.toggle('withsub', !!n.sub.v);
    });
  }
  function ago(s) { return s < 60 ? s + ' s geleden' : s < 3600 ? Math.round(s / 60) + ' min geleden' : Math.round(s / 3600) + ' uur geleden'; }
  let toastT = null;
  function toast(t) { const el = $('toast'); el.textContent = t; el.style.display = ''; clearTimeout(toastT); toastT = setTimeout(() => { el.style.display = 'none'; }, 3000); }

  // ---------- knoppen ----------
  function acStep(dir) {
    if (!st || !st.raw.acOk) return;
    const r = st.raw;
    const base = acPend !== null ? acPend : Math.round(r.acS);
    const v = Math.min(r.acHi, Math.max(r.acLo, base + dir));     // de airco kent alleen hele graden
    if (v === base) return;
    acPend = v; render();
    clearTimeout(acPendTimer);
    acPendTimer = setTimeout(() => { cmd('ac', 9, Math.round(acPend * 10)); const sent = acPend; setTimeout(() => { if (acPend === sent) { acPend = null; render(); } }, 20000); }, AC_DEBOUNCE_MS);
  }
  function tdStep(dir) {
    if (!st || !st.raw.tdOk) return;
    const r = st.raw;
    const base = tdPend !== null ? tdPend : (r.tdS > 0 ? r.tdS : 18);
    const v = Math.min(25, Math.max(5, base + dir * 0.5));
    tdPend = v; render();
    clearTimeout(tdPendTimer);
    tdPendTimer = setTimeout(() => { cmd('td', 1, Math.round(tdPend * 10)); const sent = tdPend; setTimeout(() => { if (tdPend === sent) { tdPend = null; render(); } }, 30000); }, TD_DEBOUNCE_MS);
  }
  function show(id, on) { $(id).style.display = on ? '' : 'none'; }
  function gdShow() { if (st && st.gdT) $('gdTxt').textContent = st.gdT; show('gdWin', true); }

  // Boost-venster
  let bsPick = 20;
  function bsShow() { $('bsVal').textContent = fmtT(bsPick); }
  // Vakantie-venster
  let vcEnd = 0, vcT = 15;
  const DAG = ['zo', 'ma', 'di', 'wo', 'do', 'vr', 'za'], MND = ['jan', 'feb', 'mrt', 'apr', 'mei', 'jun', 'jul', 'aug', 'sep', 'okt', 'nov', 'dec'];
  function relDays(t) {
    const a = new Date(); a.setHours(12, 0, 0, 0);
    const c = new Date(t * 1000); c.setHours(12, 0, 0, 0);
    const d = Math.round((c - a) / 86400000);
    return d <= 0 ? 'vandaag' : d === 1 ? 'morgen' : d === 2 ? 'overmorgen' : 'over ' + d + ' dagen';
  }
  function vcShow() {
    const e = new Date(vcEnd * 1000);
    $('vcDay').textContent = DAG[e.getDay()] + ' ' + e.getDate() + ' ' + MND[e.getMonth()];
    $('vcRel').textContent = relDays(vcEnd);
    $('vcTime').textContent = String(e.getHours()).padStart(2, '0') + ':' + String(e.getMinutes()).padStart(2, '0');
    $('vcTemp').textContent = fmtT(vcT);
  }
  function vcStep(a) {
    const now = Date.now() / 1000;
    if (a === 1 || a === -1) {
      const e = new Date(vcEnd * 1000); e.setDate(e.getDate() + a);
      const n = e.getTime() / 1000; if (n > now + 3600 && n < now + 90 * 86400) vcEnd = n;
    } else if (a === 2 || a === -2) {
      const e = new Date(vcEnd * 1000);
      let m = e.getHours() * 60 + e.getMinutes() + (a > 0 ? 30 : -30);
      m = (m + 1440) % 1440;
      e.setHours(Math.floor(m / 60), m % 60, 0, 0);
      const n = e.getTime() / 1000; if (n > now + 3600 && n < now + 90 * 86400) vcEnd = n;
    } else vcT = Math.min(20, Math.max(12, vcT + (a > 0 ? 0.5 : -0.5)));
    vcShow();
  }

  function wire() {
    $('acPw').onclick = () => { if (st && st.raw.acOk) cmd('ac', 1, st.raw.acOn ? 0 : 1); };
    $('acMinus').onclick = () => acStep(-1);
    $('acPlus').onclick = () => acStep(1);
    $('tdMinus').onclick = () => tdStep(-1);
    $('tdPlus').onclick = () => tdStep(1);
    $('tdSch').onclick = () => { if (st && !st.raw.sl) { tdPend = null; cmd('td', 3, 0); } };
    $('tdOff').onclick = () => { if (st) { tdPend = null; cmd('td', 2, 0); } };
    $('nEco').onclick = () => {
      if (!st) return;
      const r = st.raw;
      if (r.gd) { gdShow(); return; }
      if (r.sl && r.man) cmd('eco', 1); else cmd('eco', r.sl ? 0 : 1);
    };
    $('nBs').onclick = () => {
      if (!st) return;
      const r = st.raw;
      if (r.gd) { gdShow(); return; }
      if (r.bs) { cmd('boost', 0); return; }
      bsPick = Math.min(25, Math.max(15, r.cf || 20)); bsShow(); show('bsWin', true);
    };
    $('bsMinus').onclick = () => { bsPick = Math.max(15, bsPick - 0.5); bsShow(); };
    $('bsPlus').onclick = () => { bsPick = Math.min(25, bsPick + 0.5); bsShow(); };
    $('bsCancel').onclick = () => show('bsWin', false);
    $('bsStart').onclick = () => { show('bsWin', false); cmd('boost', 1, 0, bsPick); };
    $('nVc').onclick = () => {
      if (!st) return;
      const r = st.raw;
      if (r.gd) { gdShow(); return; }
      if (r.vc) { vcEnd = r.vcE; vcT = r.vcT; }
      else {
        const t = new Date(); t.setDate(t.getDate() + 1); t.setHours(18, 0, 0, 0);
        vcEnd = t.getTime() / 1000; vcT = r.vcT >= 12 && r.vcT <= 20 ? r.vcT : 15;
      }
      show('vcStop', r.vc);
      $('vcCancel').querySelector('span').textContent = r.vc ? 'Sluiten' : 'Annuleren';
      $('vcStart').querySelector('span').textContent = r.vc ? 'Opslaan' : 'Start';
      vcShow(); show('vcWin', true);
    };
    for (const [id, a] of [['vcDayM', -1], ['vcDayP', 1], ['vcTimeM', -2], ['vcTimeP', 2], ['vcTempM', -3], ['vcTempP', 3]]) $(id).onclick = () => vcStep(a);
    $('vcCancel').onclick = () => show('vcWin', false);
    $('vcStop').onclick = () => { show('vcWin', false); cmd('vac', 0); };
    $('vcStart').onclick = () => { show('vcWin', false); cmd('vac', 1, 0, vcT, Math.round(vcEnd)); };
    $('gdOk').onclick = () => { show('gdWin', false); cmd('guard'); };
    $('gdCancel').onclick = () => show('gdWin', false);
    for (const w of ['bsWin', 'vcWin', 'gdWin']) $(w).addEventListener('click', e => { if (e.target.id === w) show(w, false); });
  }

  function wirePaste() {
    $('pairBtn').onclick = () => {
      const v = ($('pairIn').value || '').trim();
      const i = v.indexOf('#');
      const p = parsePairing(i >= 0 ? v.slice(i) : '#' + v);
      if (!p) { show('pairErr', true); return; }
      try { localStorage.setItem('dts-app', JSON.stringify(p)); } catch (e) {}
      location.hash = '#k=' + p.k + '&c=' + p.c + '&s=' + p.s;
      location.reload();
    };
  }
  async function start() {
    pair = loadPairing();
    if (!pair) { show('nopair', true); show('wait', false); wirePaste(); return; }
    try { key = await importKey(b64uDecode(pair.k)); }
    catch (e) { show('nopair', true); show('wait', false); return; }
    wire();
    await pollOnce('10m');                                 // laatst bekende stand meteen tonen
    render();
    subscribe();
    startHello();
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible') { pollOnce(lastMsgTime ? lastMsgTime : '10m'); startHello(); }
      else stopHello();
    });
    setInterval(render, 1000);
  }
  window.dtsApp = { render, state: () => st };            // voor de tests
  document.addEventListener('DOMContentLoaded', start);
})();
