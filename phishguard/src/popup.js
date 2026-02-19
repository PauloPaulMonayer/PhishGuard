// ============================================================
// PhishGuard - Popup v2 (Analysis + Stats)
// ============================================================

// ── Tab switching ─────────────────────────────────────────────
function switchTab(name, el) {
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  el.classList.add('active');
  document.getElementById(`tab-${name}`).classList.add('active');

  if (name === 'stats') loadStats();
}

// ── On popup open ─────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  loadAnalysis();
});

// =============================================================
// ANALYSIS TAB
// =============================================================
function loadAnalysis() {
  chrome.runtime.sendMessage({ action: 'getLastAnalysis' }, (data) => {
    if (!data || !data.lastAnalysis) return;
    renderAnalysis(data.lastAnalysis, data.lastEmailData, data.analysisTime);
  });
}

function renderAnalysis(results, emailData, time) {
  const root = document.getElementById('analysis-content');
  const lvl  = results.level;

  const ICONS  = { safe:'🛡️', suspicious:'⚠️', danger:'🚨' };
  const LABELS = { safe:'SECURE', suspicious:'SUSPICIOUS', danger:'THREAT DETECTED' };
  const SUBS   = { safe:'No threats found', suspicious:'Review recommended', danger:'High phishing risk' };
  const SEV_MAP = { critical:'c', high:'h', medium:'m', low:'lo' };

  const barPct  = Math.min(Math.round((results.score / 80) * 100), 100);
  const timeStr = time ? new Date(time).toLocaleTimeString([], { hour:'2-digit', minute:'2-digit' }) : '--:--';

  // VT status indicator
  const isVtScanned = results.vtScanned;
  const vtScanningHTML = !isVtScanned && (emailData?.linkCount > 0) ? `
    <div class="vt-scanning">
      <div class="vt-label">⚡ VIRUSTOTAL SCANNING LINKS...</div>
      <div class="vt-bar"><div class="vt-bar-fill"></div></div>
    </div>
  ` : '';

  // VT metadata
  let vtMetaVal = '—';
  let vtMetaClass = '';
  if (isVtScanned) {
    const vtFindings = (results.findings || []).filter(f => f.type === 'virustotal');
    const threats = vtFindings.filter(f => f.severity !== 'low');
    if (threats.length > 0) {
      vtMetaVal = `${threats.length} threat(s) detected!`;
      vtMetaClass = 'vt-bad';
    } else {
      vtMetaVal = `${results.vtLinkCount || 0} link(s) clean ✓`;
      vtMetaClass = 'vt-ok';
    }
  } else if (emailData?.linkCount > 0) {
    vtMetaVal = 'scanning...';
    vtMetaClass = 'vt-scan';
  }

  // Findings HTML
  let findingsHTML;
  if (!results.findings || results.findings.length === 0) {
    findingsHTML = `<div class="allclear">✓ NO THREATS — EMAIL APPEARS CLEAN</div>`;
  } else {
    findingsHTML = results.findings.map((f, i) => {
      const sev = SEV_MAP[f.severity] || 'm';
      const vtLinkHTML = f.vtLink
        ? `<a class="fvt" href="${f.vtLink}" target="_blank">VT→</a>`
        : '';
      return `
        <div class="fc ${sev}" style="animation-delay:${i * 0.05}s">
          <span class="fi">${f.icon}</span>
          <span class="ft">${f.text}</span>
          ${vtLinkHTML}
          <span class="fb">${f.severity?.toUpperCase() || 'INFO'}</span>
        </div>
      `;
    }).join('');
  }

  root.innerHTML = `
    <div class="sz ${lvl}">
      <div class="sz-top">
        <div class="sz-ring">${ICONS[lvl]}</div>
        <div>
          <div class="sz-lbl">${LABELS[lvl]}</div>
          <div class="sz-sub">${SUBS[lvl]} · ${timeStr}</div>
        </div>
        <div class="sc-col">
          <div class="sc-num" id="scoreNum">0</div>
          <div class="sc-lbl">RISK SCORE</div>
        </div>
      </div>
      <div class="bar-wrap">
        <div class="bar-track">
          <div class="bar-fill" id="scoreBar" style="width:0%"></div>
        </div>
      </div>
      ${vtScanningHTML}
      <div class="meta">
        ${emailData?.sender ? `<div class="m-row"><span class="m-key">FROM</span><span class="m-val">${emailData.sender}</span></div>` : ''}
        ${emailData?.subject ? `<div class="m-row"><span class="m-key">SUBJ</span><span class="m-val">${emailData.subject.substring(0,52)}${emailData.subject.length>52?'…':''}</span></div>` : ''}
        <div class="m-row"><span class="m-key">LINKS</span><span class="m-val">${emailData?.linkCount ?? 0} found</span></div>
        <div class="m-row"><span class="m-key">VT</span><span class="m-val ${vtMetaClass}">${vtMetaVal}</span></div>
        <div class="m-row"><span class="m-key">FLAGS</span><span class="m-val">${results.findings?.length ?? 0} indicator(s)</span></div>
      </div>
    </div>
    <div class="fw">
      <div class="fh">THREAT INDICATORS</div>
      ${findingsHTML}
    </div>
  `;

  // Animate score counter
  animateScore(results.score, barPct);

  // Poll for VT results if still scanning
  if (!isVtScanned && emailData?.linkCount > 0) {
    setTimeout(() => {
      loadAnalysis(); // refresh after 5s
    }, 5000);
  }
}

function animateScore(target, barPct) {
  const el  = document.getElementById('scoreNum');
  const bar = document.getElementById('scoreBar');
  if (!el) return;
  let cur = 0;
  const step = Math.max(1, Math.ceil(target / 25));
  const iv = setInterval(() => {
    cur = Math.min(cur + step, target);
    el.textContent = cur;
    if (cur >= target) clearInterval(iv);
  }, 35);
  setTimeout(() => { if (bar) bar.style.width = barPct + '%'; }, 80);
}

// =============================================================
// STATS TAB
// =============================================================
function loadStats() {
  chrome.runtime.sendMessage({ action: 'getStats' }, (data) => {
    if (!data || !data.summary) return;
    renderStats(data.summary);
  });
}

function renderStats(s) {
  const root = document.getElementById('stats-content');
  const a = s.allTime;

  // Chart - find max for scaling
  const maxVal = Math.max(...s.chart.map(d => d.total), 1);

  const chartHTML = s.chart.map(day => {
    const h = Math.max(Math.round((day.total / maxVal) * 44), day.total > 0 ? 4 : 2);
    const color = day.danger > 0 ? '#ff3b5c' : day.suspicious > 0 ? '#ffcc00' : '#00ff88';
    return `
      <div class="chart-col">
        <div class="chart-bar-wrap">
          <div class="chart-bar" style="height:${h}px; background:${color}; opacity:${day.total > 0 ? 1 : 0.2}"></div>
        </div>
        <div class="chart-day">${day.label}</div>
      </div>
    `;
  }).join('');

  const worstHTML = s.worstEmail ? `
    <div class="worst-box">
      <div class="worst-title">🔴 HIGHEST THREAT DETECTED</div>
      <div class="worst-row"><span>SUBJ: </span>${s.worstEmail.subject}</div>
      <div class="worst-row"><span>FROM: </span>${s.worstEmail.sender}</div>
      <div class="worst-row"><span>SCORE: </span><span style="color:var(--red)">${s.worstEmail.score}</span> · ${s.worstEmail.date}</div>
    </div>
  ` : '';

  root.innerHTML = `
    <div class="stats-wrap">

      <!-- All time counters -->
      <div class="stat-grid">
        <div class="stat-card">
          <div class="stat-num c-total">${a.total}</div>
          <div class="stat-lbl">TOTAL</div>
        </div>
        <div class="stat-card">
          <div class="stat-num c-safe">${a.safe}</div>
          <div class="stat-lbl">SAFE</div>
        </div>
        <div class="stat-card">
          <div class="stat-num c-dan">${a.danger}</div>
          <div class="stat-lbl">THREATS</div>
        </div>
        <div class="stat-card">
          <div class="stat-num c-sus">${a.suspicious}</div>
          <div class="stat-lbl">SUSPICIOUS</div>
        </div>
        <div class="stat-card">
          <div class="stat-num c-vt">${a.vtThreats}</div>
          <div class="stat-lbl">VT HITS</div>
        </div>
        <div class="stat-card">
          <div class="stat-num" style="color:var(--cyan);font-size:16px">${a.total > 0 ? Math.round(((a.safe)/a.total)*100) : 100}%</div>
          <div class="stat-lbl">CLEAN RATE</div>
        </div>
      </div>

      <!-- This week -->
      <div class="week-box">
        <div class="week-title">THIS WEEK</div>
        <div class="week-row">
          <span class="week-lbl">Emails analyzed</span>
          <span class="week-val" style="color:var(--cyan)">${s.thisWeek.total}</span>
        </div>
        <div class="week-row">
          <span class="week-lbl">Threats blocked</span>
          <span class="week-val" style="color:var(--red)">${s.thisWeek.danger}</span>
        </div>
        <div class="week-row">
          <span class="week-lbl">VT detections</span>
          <span class="week-val" style="color:#a78bfa">${s.thisWeek.vtThreats}</span>
        </div>
        <div class="week-row">
          <span class="week-lbl">Today</span>
          <span class="week-val" style="color:var(--txt)">${s.today.total} emails</span>
        </div>
      </div>

      <!-- 7-day chart -->
      <div class="chart-wrap">
        <div class="chart-title">7-DAY ACTIVITY</div>
        <div class="chart-bars">${chartHTML}</div>
      </div>

      <!-- Worst email -->
      ${worstHTML}

      <!-- Reset -->
      <button class="reset-btn" onclick="resetStats()">⟳ RESET STATISTICS</button>
    </div>
  `;
}

function resetStats() {
  if (!confirm('Reset all PhishGuard statistics? This cannot be undone.')) return;
  chrome.runtime.sendMessage({ action: 'resetStats' }, () => {
    loadStats();
  });
}
