// ============================================================
// PhishGuard - Popup v2 (Security-Hardened)
// ============================================================
// 🔐 כל מידע שמגיע מ-storage מוכנס רק דרך textContent
// ============================================================

// ── helpers ──────────────────────────────────────────────────
function sanitize(str) {
  return String(str ?? '')
    .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
    .replace(/"/g,'&quot;').replace(/'/g,'&#x27;');
}

function el(tag, cls, txt) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (txt !== undefined) e.textContent = txt; // textContent, לא innerHTML!
  return e;
}

// ── Tab switching — event listeners only (no inline onclick) ──
function switchTab(name) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.getElementById(`tab-btn-${name}`)?.classList.add('active');
  document.getElementById(`tab-${name}`)?.classList.add('active');
  if (name === 'stats') loadStats();
}

document.addEventListener('DOMContentLoaded', () => {
  // Wire up tab buttons
  document.getElementById('tab-btn-analysis')?.addEventListener('click', () => switchTab('analysis'));
  document.getElementById('tab-btn-stats')?.addEventListener('click',    () => switchTab('stats'));

  loadAnalysis();
});

// ============================================================
// ANALYSIS TAB
// ============================================================
function loadAnalysis() {
  chrome.runtime.sendMessage({ action: 'getLastAnalysis' }, (data) => {
    if (data?.lastAnalysis) renderAnalysis(data.lastAnalysis, data.lastEmailData, data.analysisTime);
  });
}

function renderAnalysis(results, emailData, time) {
  const root = document.getElementById('analysis-content');
  root.innerHTML = ''; // מחק תוכן ישן

  const lvl = ['safe','suspicious','danger'].includes(results.level) ? results.level : 'safe';

  const ICONS  = { safe:'🛡️', suspicious:'⚠️', danger:'🚨' };
  const LABELS = { safe:'SECURE', suspicious:'SUSPICIOUS', danger:'THREAT DETECTED' };
  const SUBS   = { safe:'No threats found', suspicious:'Review recommended', danger:'High phishing risk' };
  const SEV_MAP = { critical:'c', high:'h', medium:'m', low:'lo' };

  const barPct  = Math.min(Math.round((Math.max(0, results.score) / 80) * 100), 100);
  const timeStr = time ? new Date(time).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'}) : '--:--';

  // ── Status zone ───────────────────────────────────────────
  const sz = el('div', `sz ${lvl}`);

  const szTop = el('div', 'sz-top');
  const ring  = el('div', 'sz-ring', ICONS[lvl]);
  const lblWrap = el('div');
  const lbl = el('div', 'sz-lbl', LABELS[lvl]);
  const sub = el('div', 'sz-sub', `${SUBS[lvl]} · ${timeStr}`);
  lblWrap.append(lbl, sub);

  const scoreCol = el('div', 'sc-col');
  const scoreNum = el('div', 'sc-num', '0');
  scoreNum.id = 'scoreNum';
  const scoreLbl = el('div', 'sc-lbl', 'RISK SCORE');
  scoreCol.append(scoreNum, scoreLbl);
  szTop.append(ring, lblWrap, scoreCol);

  const barWrap  = el('div', 'bar-wrap');
  const barTrack = el('div', 'bar-track');
  const barFill  = el('div', 'bar-fill');
  barFill.id = 'scoreBar';
  barFill.style.width = '0%';
  barTrack.appendChild(barFill);
  barWrap.appendChild(barTrack);

  // VT indicator
  const isVtScanned = !!results.vtScanned;
  if (!isVtScanned && (emailData?.linkCount || 0) > 0) {
    const vtScan = el('div', 'vt-scanning');
    vtScan.append(
      el('div', 'vt-label', '⚡ VIRUSTOTAL SCANNING LINKS...'),
      (() => { const b=el('div','vt-bar'); b.appendChild(el('div','vt-bar-fill')); return b; })()
    );
    sz.append(szTop, barWrap, vtScan);
  } else {
    sz.append(szTop, barWrap);
  }

  // Metadata
  const meta = el('div', 'meta');
  const addMeta = (key, val, extraClass = '') => {
    const row = el('div', 'm-row');
    row.append(el('span', 'm-key', key), el('span', `m-val ${extraClass}`.trim(), val));
    meta.appendChild(row);
  };

  if (emailData?.sender) addMeta('FROM', emailData.sender.substring(0,60));
  if (emailData?.subject) addMeta('SUBJ', emailData.subject.substring(0,52) + (emailData.subject.length>52?'…':''));
  addMeta('LINKS', `${emailData?.linkCount ?? 0} found`);

  // VT status text
  let vtVal = '—', vtClass = '';
  if (isVtScanned) {
    const vtBad = (results.findings||[]).filter(f => f.type==='virustotal' && f.severity!=='low');
    vtVal   = vtBad.length > 0 ? `${vtBad.length} threat(s) detected!` : `${results.vtLinkCount||0} link(s) clean ✓`;
    vtClass = vtBad.length > 0 ? 'vt-bad' : 'vt-ok';
  } else if ((emailData?.linkCount||0) > 0) {
    vtVal = 'scanning...'; vtClass = 'vt-scan';
  }
  addMeta('VT', vtVal, vtClass);
  addMeta('FLAGS', `${results.findings?.length ?? 0} indicator(s)`);
  sz.appendChild(meta);
  root.appendChild(sz);

  // ── Findings ──────────────────────────────────────────────
  const fw = el('div', 'fw');
  const fh = el('div', 'fh', 'THREAT INDICATORS');
  fw.appendChild(fh);

  if (!results.findings || results.findings.length === 0) {
    fw.appendChild(el('div', 'allclear', '✓ NO THREATS — EMAIL APPEARS CLEAN'));
  } else {
    results.findings.forEach((f, i) => {
      const sev = SEV_MAP[f.severity] || 'm';
      const card = el('div', `fc ${sev}`);
      card.style.animationDelay = `${i * 0.05}s`;

      card.append(
        el('span', 'fi', f.icon || '⚠️'),          // textContent - safe
        el('span', 'ft', f.text || ''),              // textContent - safe, מונע XSS
        el('span', 'fb', (f.severity||'medium').toUpperCase())
      );

      // VT link - validated
      if (f.vtLink && isValidVTLink(f.vtLink)) {
        const a = document.createElement('a');
        a.className = 'fvt';
        a.textContent = 'VT→';
        a.href = f.vtLink;
        a.target = '_blank';
        a.rel = 'noopener noreferrer'; // 🔐 מניעת tab hijacking
        card.appendChild(a);
      }

      fw.appendChild(card);
    });
  }

  root.appendChild(fw);

  // Animate
  animateCounter(results.score, barPct);

  // Poll אם VT עדיין רץ
  if (!isVtScanned && (emailData?.linkCount||0) > 0) {
    setTimeout(loadAnalysis, 5000);
  }
}

function isValidVTLink(url) {
  try {
    const p = new URL(url);
    return p.hostname === 'www.virustotal.com' && p.protocol === 'https:';
  } catch { return false; }
}

function animateCounter(target, barPct) {
  const numEl = document.getElementById('scoreNum');
  const barEl = document.getElementById('scoreBar');
  if (!numEl) return;
  let cur = 0;
  const step = Math.max(1, Math.ceil(target / 25));
  const iv = setInterval(() => {
    cur = Math.min(cur + step, target);
    numEl.textContent = cur;
    if (cur >= target) clearInterval(iv);
  }, 35);
  setTimeout(() => { if (barEl) barEl.style.width = barPct + '%'; }, 80);
}

// ============================================================
// STATS TAB
// ============================================================
function loadStats() {
  chrome.runtime.sendMessage({ action: 'getStats' }, (data) => {
    if (data?.summary) renderStats(data.summary);
  });
}

function renderStats(s) {
  const root = document.getElementById('stats-content');
  root.innerHTML = '';

  const a = s.allTime;
  const wrap = el('div', 'stats-wrap');

  // ── Grid counters ─────────────────────────────────────────
  const grid = el('div', 'stat-grid');
  const cards = [
    { num: a.total,      lbl: 'TOTAL',     cls: 'c-total' },
    { num: a.safe,       lbl: 'SAFE',      cls: 'c-safe'  },
    { num: a.danger,     lbl: 'THREATS',   cls: 'c-dan'   },
    { num: a.suspicious, lbl: 'SUSPICIOUS',cls: 'c-sus'   },
    { num: a.vtThreats,  lbl: 'VT HITS',   cls: 'c-vt'    },
    { num: a.total > 0 ? Math.round((a.safe/a.total)*100) : 100, lbl: 'CLEAN %', cls: 'c-total', suffix: '%' },
  ];
  cards.forEach(c => {
    const card = el('div', 'stat-card');
    const num  = el('div', `stat-num ${c.cls}`, `${c.num}${c.suffix||''}`);
    const lbl  = el('div', 'stat-lbl', c.lbl);
    card.append(num, lbl);
    grid.appendChild(card);
  });
  wrap.appendChild(grid);

  // ── This week ─────────────────────────────────────────────
  const weekBox = el('div', 'week-box');
  weekBox.appendChild(el('div', 'week-title', 'THIS WEEK'));
  const weekRows = [
    ['Emails analyzed', s.thisWeek.total,    'var(--cyan)'],
    ['Threats detected', s.thisWeek.danger,  'var(--red)'],
    ['VT detections',   s.thisWeek.vtThreats,'#a78bfa'],
    ['Today',           `${s.today.total} emails`, 'var(--txt)'],
  ];
  weekRows.forEach(([label, val, color]) => {
    const row = el('div', 'week-row');
    const lbl = el('span', 'week-lbl', label);
    const v   = el('span', 'week-val', String(val));
    v.style.color = color;
    row.append(lbl, v);
    weekBox.appendChild(row);
  });
  wrap.appendChild(weekBox);

  // ── Chart ─────────────────────────────────────────────────
  const chartBox = el('div', 'chart-wrap');
  chartBox.appendChild(el('div', 'chart-title', '7-DAY ACTIVITY'));
  const bars = el('div', 'chart-bars');
  const maxVal = Math.max(...s.chart.map(d => d.total), 1);
  s.chart.forEach(day => {
    const h     = Math.max(Math.round((day.total / maxVal) * 44), day.total > 0 ? 4 : 2);
    const color = day.danger > 0 ? '#ff3b5c' : day.suspicious > 0 ? '#ffcc00' : '#00ff88';
    const col   = el('div', 'chart-col');
    const bw    = el('div', 'chart-bar-wrap');
    const bar   = el('div', 'chart-bar');
    bar.style.height  = `${h}px`;
    bar.style.background = color;
    bar.style.opacity = day.total > 0 ? '1' : '0.2';
    bw.appendChild(bar);
    col.append(bw, el('div', 'chart-day', day.label));
    bars.appendChild(col);
  });
  chartBox.appendChild(bars);
  wrap.appendChild(chartBox);

  // ── Worst email ───────────────────────────────────────────
  if (s.worstEmail) {
    const w = s.worstEmail;
    const box = el('div', 'worst-box');
    box.appendChild(el('div', 'worst-title', '🔴 HIGHEST THREAT DETECTED'));
    // textContent מגן מפני XSS גם אם subject/sender מכילים HTML
    const rows = [
      `SUBJ: ${w.subject}`,
      `FROM: ${w.sender}`,
      `SCORE: ${w.score} · ${w.date}`,
    ];
    rows.forEach(txt => {
      const r = el('div', 'worst-row');
      r.textContent = txt;
      box.appendChild(r);
    });
    wrap.appendChild(box);
  }

  // ── Reset ─────────────────────────────────────────────────
  const resetBtn = document.createElement('button');
  resetBtn.className = 'reset-btn';
  resetBtn.textContent = '⟳ RESET STATISTICS';
  resetBtn.addEventListener('click', () => {
    if (!confirm('Reset all statistics? Cannot be undone.')) return;
    chrome.runtime.sendMessage({ action: 'resetStats' }, () => loadStats());
  });
  wrap.appendChild(resetBtn);

  root.appendChild(wrap);
}
