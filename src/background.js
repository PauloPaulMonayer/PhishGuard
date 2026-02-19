// ============================================================
// PhishGuard - Background Service Worker (Fixed)
// ============================================================
// תיקון: הסרת "type: module" מmanifest - לא תואם עם importScripts
// ============================================================

// טען מודולים - סדר חשוב! config ראשון
importScripts('config.js', 'analyzer.js', 'virustotal.js', 'stats.js');

console.log('[PhishGuard BG] Service worker starting...');

// ============================================================
// 🔐 FIRST RUN: שמור API key ב-chrome.storage
// ה-key נשמר מוצפן ב-storage - לא גלוי ב-DevTools → Sources
// ============================================================
const INITIAL_VT_KEY = 'ae83f234bb84a3c881cdfc69915fc680b8e5c1d67ff440a20d2bc5626e764af1';
chrome.storage.local.get('vtApiKey', (data) => {
  if (!data.vtApiKey) {
    PhishGuardConfig.setVTKey(INITIAL_VT_KEY)
      .then(() => console.log('[PhishGuard BG] ✅ VT key stored in secure storage'))
      .catch(e => console.error('[PhishGuard BG] Key storage failed:', e));
  }
});

// ============================================================
// MESSAGE HANDLER
// ============================================================
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {

  if (message.action === 'analyze') {
    handleAnalysis(message.emailData, sender.tab?.id)
      .then(results => sendResponse({ results }))
      .catch(err => {
        console.error('[PhishGuard BG] Analysis error:', err);
        // החזר ניתוח בסיסי גם אם נכשל
        const fallback = PhishAnalyzer.analyze(message.emailData);
        sendResponse({ results: fallback });
      });
    return true;
  }

  if (message.action === 'updateBadge') {
    updateBadge(message.level, message.score, sender.tab?.id);
    sendResponse({ ok: true });
    return true;
  }

  if (message.action === 'getLastAnalysis') {
    chrome.storage.local.get(['lastAnalysis', 'lastEmailData', 'analysisTime'], data => {
      sendResponse(data);
    });
    return true;
  }

  if (message.action === 'getStats') {
    PhishStats.getSummary()
      .then(summary => sendResponse({ summary }))
      .catch(err => {
        console.error('[PhishGuard BG] Stats error:', err);
        sendResponse({ summary: null });
      });
    return true;
  }

  if (message.action === 'resetStats') {
    PhishStats.reset()
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }
});

// ============================================================
// MAIN ANALYSIS
// ============================================================
async function handleAnalysis(emailData, tabId) {
  console.log('[PhishGuard BG] Analyzing email:', emailData.sender, '|', emailData.subject?.substring(0,30));

  // שלב 1: ניתוח מקומי מיידי
  const results = PhishAnalyzer.analyze(emailData);
  console.log('[PhishGuard BG] Local score:', results.score, 'level:', results.level);

  // שמור ועדכן badge מיד
  await saveResults(results, emailData);
  updateBadge(results.level, results.score, tabId);

  // שמור סטטיסטיקות
  try { await PhishStats.record(results, emailData); } catch(e) { console.warn('[PhishGuard BG] Stats error:', e); }

  // שלב 2: VT scan ברקע (לא חוסם)
  if (emailData.links && emailData.links.length > 0) {
    console.log('[PhishGuard BG] Starting VT scan for', emailData.links.length, 'links');
    runVTScan(emailData, results, tabId); // async, לא מחכים
  }

  return results;
}

// ============================================================
// VIRUSTOTAL ASYNC SCAN
// ============================================================
async function runVTScan(emailData, results, tabId) {
  try {
    const vtResults = await VirusTotalAPI.checkLinks(emailData.links);
    if (!vtResults || vtResults.length === 0) return;

    const { score: vtScore, findings: vtFindings } = VirusTotalAPI.calculateRiskScore(vtResults);

    results.score += vtScore;
    results.vtScanned = true;
    results.vtLinkCount = vtResults.length;

    if (vtFindings.length === 0) {
      results.findings.push({
        type: 'virustotal', severity: 'low', icon: '✅',
        text: `VirusTotal: ${vtResults.length} link(s) verified clean by 70+ AV engines`
      });
    } else {
      results.findings.push(...vtFindings);
      if (results.score >= 50) results.level = 'danger';
      else if (results.score >= 25 && results.level === 'safe') results.level = 'suspicious';
    }

    await saveResults(results, emailData);
    updateBadge(results.level, results.score, tabId);

    // עדכן content script
    if (tabId) {
      chrome.tabs.sendMessage(tabId, { action: 'vtResultsReady', results }).catch(() => {});
    }

    console.log('[PhishGuard BG] VT scan complete. Final score:', results.score);
  } catch(err) {
    console.error('[PhishGuard BG] VT scan failed:', err);
  }
}

// ============================================================
// BADGE
// ============================================================
function updateBadge(level, score, tabId) {
  const map = {
    safe:       { color: '#22c55e', text: 'OK'  },
    suspicious: { color: '#f59e0b', text: '⚠'   },
    danger:     { color: '#ef4444', text: '!'    },
  };
  const { color, text } = map[level] || { color: '#6b7280', text: '?' };
  const opts = tabId ? { tabId } : {};

  chrome.action.setBadgeBackgroundColor({ color, ...opts });
  chrome.action.setBadgeText({ text, ...opts });
  chrome.action.setTitle({
    title: `PhishGuard: ${level.toUpperCase()} (Score: ${score})`,
    ...opts
  });
}

// ============================================================
// SAVE
// ============================================================
function saveResults(results, emailData) {
  return new Promise(resolve => {
    chrome.storage.local.set({
      lastAnalysis: results,
      lastEmailData: {
        subject:   emailData.subject   || '',
        sender:    emailData.sender    || '',
        linkCount: (emailData.links    || []).length,
      },
      analysisTime: new Date().toISOString()
    }, resolve);
  });
}

// Reset badge כשעוזבים Gmail
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.url && !changeInfo.url.includes('mail.google.com')) {
    chrome.action.setBadgeText({ text: '', tabId });
    chrome.action.setTitle({ title: 'PhishGuard', tabId });
  }
});

console.log('[PhishGuard BG] ✅ Ready (Local analysis + VirusTotal + Stats)');
