// ============================================================
// PhishGuard - Background Service Worker v2
// ============================================================
// עכשיו עם:
//   ✅ VirusTotal API integration
//   ✅ Statistics tracking
//   ✅ Smart caching
// ============================================================

// טען את כל המודולים
importScripts('config.js', 'analyzer.js', 'virustotal.js', 'stats.js');

// ============================================================
// MESSAGE HANDLER - מקבל הודעות מ-content.js ו-popup.js
// ============================================================
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {

  // ── ניתוח מייל מלא ──────────────────────────────────────
  if (message.action === 'analyze') {
    handleAnalysis(message.emailData, sender.tab?.id)
      .then(results => sendResponse({ results }))
      .catch(err => {
        console.error('[PhishGuard] Analysis error:', err);
        sendResponse({ results: null });
      });
    return true; // חשוב! מאפשר async response
  }

  // ── עדכן badge ──────────────────────────────────────────
  if (message.action === 'updateBadge') {
    updateBadge(message.level, message.score, sender.tab?.id);
    sendResponse({ ok: true });
    return true;
  }

  // ── קבל ניתוח אחרון ─────────────────────────────────────
  if (message.action === 'getLastAnalysis') {
    chrome.storage.local.get(['lastAnalysis', 'lastEmailData', 'analysisTime'], data => {
      sendResponse(data);
    });
    return true;
  }

  // ── קבל סטטיסטיקות ──────────────────────────────────────
  if (message.action === 'getStats') {
    PhishStats.getSummary()
      .then(summary => sendResponse({ summary }))
      .catch(() => sendResponse({ summary: null }));
    return true;
  }

  // ── אפס סטטיסטיקות ──────────────────────────────────────
  if (message.action === 'resetStats') {
    PhishStats.reset()
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }

  // ── סטטוס VT (כמה quota נשאר) ───────────────────────────
  if (message.action === 'getVTStatus') {
    sendResponse({
      queueLength: VirusTotalAPI._queue.length,
      cacheSize: Object.keys(VirusTotalAPI._cache).length,
      lastRequest: VirusTotalAPI._lastRequestTime
    });
    return true;
  }
});

// ============================================================
// MAIN ANALYSIS HANDLER
// ============================================================
async function handleAnalysis(emailData, tabId) {

  // שלב 1: ניתוח מקומי מהיר (מיידי)
  const localResults = PhishAnalyzer.analyze(emailData);
  console.log(`[PhishGuard] Local analysis: score=${localResults.score}, level=${localResults.level}`);

  // שמור תוצאות ביניים לפופאפ (לפני VT - מהיר יותר)
  await saveResults(localResults, emailData);
  updateBadge(localResults.level, localResults.score, tabId);

  // שלב 2: VirusTotal scan (async - לא חוסם)
  if (emailData.links && emailData.links.length > 0) {
    console.log(`[PhishGuard] Starting VirusTotal scan for ${emailData.links.length} links...`);

    // הרץ VT scan ברקע - לא מחכים לו לפני שמחזירים תוצאות
    runVTScanAsync(emailData, localResults, tabId);
  }

  // שלב 3: שמור סטטיסטיקות
  await PhishStats.record(localResults, emailData);

  return localResults;
}

// ============================================================
// VIRUSTOTAL ASYNC SCAN
// רץ ברקע - יעדכן badge ופופאפ כשיסיים
// ============================================================
async function runVTScanAsync(emailData, localResults, tabId) {
  try {
    const vtResults = await VirusTotalAPI.checkLinks(emailData.links);

    if (!vtResults || vtResults.length === 0) {
      console.log('[PhishGuard] VT: no results');
      return;
    }

    // חשב תוספת ציון מ-VT
    const { score: vtScore, findings: vtFindings } = VirusTotalAPI.calculateRiskScore(vtResults);

    if (vtScore === 0) {
      console.log('[PhishGuard] VT: all links clean ✓');
      // הוסף finding חיובי
      localResults.findings.push({
        type: 'virustotal',
        severity: 'low',
        icon: '✅',
        text: `VirusTotal: ${vtResults.length} link(s) verified clean by 70+ security engines`
      });
    } else {
      // הוסף ממצאי VT לתוצאות
      localResults.score += vtScore;
      localResults.findings.push(...vtFindings);

      // עדכן level אם הציון עלה
      if (localResults.score >= PhishGuardConfig.SCORE_SUSPICIOUS &&
          localResults.level === 'safe') {
        localResults.level = 'suspicious';
      }
      if (localResults.score >= PhishGuardConfig.SCORE_SUSPICIOUS &&
          localResults.level !== 'danger') {
        localResults.level = 'danger';
      }
    }

    // הוסף תג שVT רץ
    localResults.vtScanned = true;
    localResults.vtLinkCount = vtResults.length;

    // עדכן storage עם תוצאות VT
    await saveResults(localResults, emailData);

    // עדכן badge עם ציון חדש
    updateBadge(localResults.level, localResults.score, tabId);

    // עדכן stats
    await PhishStats.record(localResults, emailData);

    console.log(`[PhishGuard] VT scan complete. New score: ${localResults.score}`);

    // שלח הודעה ל-content.js לרענן את ה-banner
    if (tabId) {
      chrome.tabs.sendMessage(tabId, {
        action: 'vtResultsReady',
        results: localResults
      }).catch(() => {}); // ignore אם tab נסגר
    }

  } catch (err) {
    console.error('[PhishGuard] VT scan failed:', err);
  }
}

// ============================================================
// BADGE MANAGEMENT
// ============================================================
function updateBadge(level, score, tabId) {
  const config = {
    safe:       { color: '#22c55e', text: 'OK' },
    suspicious: { color: '#f59e0b', text: '⚠' },
    danger:     { color: '#ef4444', text: '!' },
  };

  const { color, text } = config[level] || { color: '#6b7280', text: '?' };

  const opts = tabId ? { tabId } : {};
  chrome.action.setBadgeBackgroundColor({ color, ...opts });
  chrome.action.setBadgeText({ text, ...opts });

  const titles = {
    safe:       `PhishGuard ✓ Safe (Score: ${score})`,
    suspicious: `PhishGuard ⚠ Suspicious! (Score: ${score})`,
    danger:     `PhishGuard 🚨 DANGER! (Score: ${score})`,
  };
  chrome.action.setTitle({ title: titles[level] || 'PhishGuard', ...opts });
}

// ============================================================
// HELPER - שמור תוצאות ל-storage
// ============================================================
async function saveResults(results, emailData) {
  return new Promise(resolve => {
    chrome.storage.local.set({
      lastAnalysis: results,
      lastEmailData: {
        subject:   emailData.subject || '',
        sender:    emailData.sender  || '',
        linkCount: (emailData.links || []).length,
      },
      analysisTime: new Date().toISOString()
    }, resolve);
  });
}

// Reset badge כשעוזבים Gmail
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.url && !changeInfo.url.includes('mail.google.com')) {
    chrome.action.setBadgeText({ text: '', tabId });
    chrome.action.setTitle({ title: 'PhishGuard - Email Security Analyzer', tabId });
  }
});

console.log('[PhishGuard] Background v2 ready 🔒 (VT + Stats enabled)');
