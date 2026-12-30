// ── HawkeyeSOC KPI cards ────────────────────────────────────────────────────
// Adds one row of 3 cards under the 4 severity counts on the Alerts page:
//   Avg detection time, Avg response time (MTTR), Avg email time.
// Data comes from GET /api/kpis in proxy.py. The cards refresh every time the
// dashboard loads (Refresh button, time range change and auto refresh).
// Loaded by hawkeye-dashboard.html:  <script src="/hawkeye-kpis.js"></script>
(function () {
  const css = `
.soc-kpi { display:grid; grid-template-columns:repeat(3,1fr); gap:12px; margin-bottom:20px; }
@media(max-width:800px){ .soc-kpi{ grid-template-columns:1fr; } }
.soc-kpi .mini-kpi { position:relative; }
.soc-kpi-sub  { font-size:11px; color:var(--subtle); margin-top:6px; }
.soc-kpi-note { font-size:10.5px; color:var(--muted); margin-top:2px; }
.soc-kpi-bar  { display:flex; align-items:center; gap:8px; margin-bottom:8px; font-size:12px; color:var(--subtle); }
.soc-kpi-bar select { background:var(--surface, #12121c); color:inherit; border:1px solid var(--border, #2a2a3a);
                      border-radius:8px; padding:4px 8px; font-size:12px; }
`;
  const card = (id, label, color, tip) => `
    <div class="mini-kpi" title="${tip}">
      <div class="mini-kpi-label">${label}</div>
      <div class="mini-kpi-value" style="color:${color}" id="${id}">–</div>
      <div class="soc-kpi-sub" id="${id}-sub">Loading...</div>
      <div class="soc-kpi-note" id="${id}-note"></div>
    </div>`;
  const html = `<div class="soc-kpi-bar" id="soc-kpi-bar">
    <label for="kpi-attack">Attack:</label>
    <select id="kpi-attack">
      <option value="all">All attacks</option>
      <option value="ssh">SSH brute force (Linux)</option>
      <option value="malware">Malware file drop (Linux)</option>
      <option value="smb">SMB brute force (Windows)</option>
    </select>
  </div>
  <div class="soc-kpi" id="soc-kpi">
    ${card('kpi-detect', 'Avg detection time', '#a78bfa',
      'From the first failed login (or the file being written) to the alert firing')}
    ${card('kpi-mttr', 'Avg response time (MTTR)', 'var(--green)',
      'From the alert to the IP block or file quarantine')}
    ${card('kpi-email', 'Avg email time', '#38bdf8',
      'From the alert to the email going out')}
  </div>`;

  function insert() {
    if (document.getElementById('soc-kpi')) return true;
    const sev = document.querySelector('#page-alerts .alerts-kpi');   // the 4 severity cards
    if (!sev) return false;
    if (!document.getElementById('soc-kpi-css')) {
      const st = document.createElement('style');
      st.id = 'soc-kpi-css'; st.textContent = css;
      document.head.appendChild(st);
    }
    sev.insertAdjacentHTML('afterend', html);
    const sel = document.getElementById('kpi-attack');
    sel.value = localStorage.getItem('hawkeye-kpi-attack') || 'all';
    if (!sel.value) sel.value = 'all';
    sel.addEventListener('change', () => {
      localStorage.setItem('hawkeye-kpi-attack', sel.value);
      ['kpi-detect', 'kpi-mttr', 'kpi-email'].forEach(id => put(id, '–', 'Loading...', ''));
      loadKpis();
    });
    return true;
  }

  // 4.2 s, 45 s, 3:05
  function fmt(s) {
    if (s === null || s === undefined) return '—';
    if (s < 10) return s.toFixed(1) + ' s';
    if (s < 60) return Math.round(s) + ' s';
    let m = Math.floor(s / 60), r = Math.round(s % 60);
    if (r === 60) { m += 1; r = 0; }
    return `${m}:${String(r).padStart(2, '0')}`;
  }

  function put(id, value, sub, note) {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = value;
    document.getElementById(id + '-sub').textContent = sub;
    document.getElementById(id + '-note').textContent = note || '';
  }

  function show(id, k, noun, note) {
    if (!k || !k.count) { put(id, '—', 'No data yet', ''); return; }
    const sub = `Based on ${k.count} ${noun}${k.count !== 1 ? 's' : ''}`;
    const range = k.count > 1 ? `Fastest ${fmt(k.min)} · slowest ${fmt(k.max)}` : '';
    put(id, fmt(k.avg), sub, note || range);
  }

  async function loadKpis() {
    if (!insert()) return;
    if (typeof CFG !== 'undefined' && CFG.demo) {
      ['kpi-detect', 'kpi-mttr', 'kpi-email'].forEach(id => put(id, '—', 'Not shown in demo mode', ''));
      return;
    }
    const hours = +(document.getElementById('time-range')?.value || 24);
    try {
      const attack = document.getElementById('kpi-attack')?.value || 'all';
      const r = await fetch('/api/kpis?hours=' + encodeURIComponent(hours) + '&attack=' + encodeURIComponent(attack),
                            { credentials: 'same-origin' });
      if (r.status === 401) return;
      const j = await r.json();
      const failed = (j.errors || []).length && !j.detection;
      if (failed) {
        put('kpi-detect', '—', 'Could not read alerts', '');
        put('kpi-mttr', '—', 'Could not read alerts', '');
      } else {
        show('kpi-detect', j.detection, 'alert');
        const m = j.response || {};
        const parts = [];
        if (m.auto) parts.push(`auto block ${m.auto}`);
        if (m.manual) parts.push(`manual block ${m.manual}`);
        if (m.quarantine) parts.push(`quarantine ${m.quarantine}`);
        show('kpi-mttr', m, 'mitigated alert', parts.join(' · '));
      }
      if (j.email) show('kpi-email', j.email, 'email');
      else put('kpi-email', '—', 'Could not read the email log', '');
    } catch (e) {
      ['kpi-detect', 'kpi-mttr', 'kpi-email'].forEach(id => put(id, '—', 'Cannot reach the server', ''));
    }
  }
  window.loadKpis = loadKpis;

  // Refresh the cards whenever the dashboard reloads its data
  if (typeof window.loadAll === 'function' && !window.loadAll._kpi) {
    const orig = window.loadAll;
    const wrapped = function () {
      const p = orig.apply(this, arguments);
      Promise.resolve(p).finally(loadKpis);
      return p;
    };
    wrapped._kpi = true;
    window.loadAll = wrapped;
  }
  loadKpis();
})();
