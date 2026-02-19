// ============================================================
// PhishGuard - Content Script (Security-Hardened)
// ============================================================
// 🔐 SECURITY MEASURES:
//   ✅ כל טקסט מ-DOM עובר sanitization לפני שימוש
//   ✅ Banner נבנה עם DOM API ולא innerHTML עם untrusted data
//   ✅ VT links מאומתים לפני שמוצגים
//   ✅ console.log מושבת ב-production
// ============================================================

// Production mode - שנה ל-true לפני deploy
const PG_PRODUCTION = false;
const pgLog = PG_PRODUCTION
  ? () => {}  // noop - אין logs ב-production
  : (...a) => console.log('[PhishGuard]', ...a);

// ============================================================
// 🔐 SECURITY: HTML Sanitizer
// ============================================================
// זה הלב של ה-XSS protection.
// כל מחרוזת שמגיעה ממקור חיצוני (DOM, API) עוברת כאן לפני
// שנכנסת לכל מקום שמוצג למשתמש.
function sanitize(str) {
  if (str === null || str === undefined) return '';
  // הפוך כל תו מסוכן לentity HTML בטוח
  return String(str)
    .replace(/&/g,  '&amp;')
    .replace(/</g,  '&lt;')
    .replace(/>/g,  '&gt;')
    .replace(/"/g,  '&quot;')
    .replace(/'/g,  '&#x27;')
    .replace(/`/g,  '&#x60;')
    .replace(/\//g, '&#x2F;');
}

// ============================================================
// 🔐 SECURITY: URL Validator
// ============================================================
// מוודא שלינק הוא ל-VirusTotal בלבד לפני שמציגים אותו.
// מונע URL injection דרך ממצאי VT.
function isValidVTLink(url) {
  if (!url || typeof url !== 'string') return false;
  try {
    const parsed = new URL(url);
    return parsed.hostname === 'www.virustotal.com' &&
           parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

// ============================================================
// STEP 1 - Extract email data (read-only, no side effects)
// ============================================================
function extractEmailData() {
  const data = { subject: '', sender: '', body: '', links: [] };

  // Subject
  const subjectSelectors = ['h2.hP', '.ha h2', '[data-legacy-thread-id] h2', '.bog', '.bqe'];
  for (const sel of subjectSelectors) {
    const el = document.querySelector(sel);
    if (el && el.innerText?.trim()) {
      // innerText ו-textContent בטוחים — הם לא מריצים HTML
      data.subject = el.innerText.trim().substring(0, 200); // הגבל לאורך סביר
      pgLog('Subject:', data.subject.substring(0, 40));
      break;
    }
  }

  // Sender
  const senderSelectors = ['.gD', 'span[email]', '.go span[email]', '[data-hovercard-id]'];
  for (const sel of senderSelectors) {
    const el = document.querySelector(sel);
    if (el) {
      const emailAttr = el.getAttribute('email') || el.getAttribute('data-hovercard-id');
      // וולידציה בסיסית של פורמט email
      if (emailAttr && emailAttr.includes('@') && emailAttr.length < 254) {
        data.sender = emailAttr.trim();
        pgLog('Sender:', data.sender);
        break;
      }
    }
  }

  // Fallback sender
  if (!data.sender) {
    const match = document.body.innerText?.match(/[\w.+%-]+@[\w.-]+\.[a-z]{2,}/i);
    if (match) data.sender = match[0].substring(0, 254);
  }

  // Body + Links
  const bodySelectors = ['.a3s.aiL', '.a3s', '.ii.gt .a3s', '.adP.adO', '.gs .ii'];
  for (const sel of bodySelectors) {
    const el = document.querySelector(sel);
    if (el) {
      data.body = (el.innerText || '').substring(0, 5000); // הגבל לאורך סביר

      el.querySelectorAll('a[href]').forEach(a => {
        try {
          const href = a.href; // Chrome כבר מנרמל זאת ל-absolute URL
          const parsed = new URL(href);
          // קבל רק http/https - אל תאפשר javascript:, data:, etc.
          if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
            data.links.push({
              href: href.substring(0, 2000),
              text: (a.innerText || '').trim().substring(0, 200)
            });
          }
        } catch { /* URL לא תקין - מתעלמים */ }
      });

      if (data.body.trim() || data.links.length > 0) {
        pgLog(`Body: ${data.body.length} chars, ${data.links.length} links`);
        break;
      }
    }
  }

  return data;
}

// ============================================================
// STEP 2 - Build banner using DOM API (NO innerHTML with data)
// ============================================================
// 🔐 SECURITY: כל האלמנטים נוצרים עם createElement + textContent.
// textContent מציג טקסט בלבד - לעולם לא מריץ HTML.
// זה מונע XSS גם אם השולח שלח '<script>alert(1)</script>'
// כשמה הנושא - textContent פשוט יציג את זה כטקסט רגיל.
// ============================================================
function buildBanner(results) {
  const icons    = { safe: '🛡️', suspicious: '⚠️', danger: '🚨' };
  const titles   = {
    safe:       'PhishGuard: Email Looks Safe',
    suspicious: 'PhishGuard: Suspicious Email — Review Before Clicking',
    danger:     'PhishGuard: HIGH RISK — Likely Phishing!',
  };
  const summaries = {
    safe:       'No major phishing indicators detected.',
    suspicious: 'This email has warning signs. Proceed with caution.',
    danger:     'Multiple phishing indicators. Do NOT click links or share credentials.',
  };

  // ── Root container ────────────────────────────────────────
  const banner = document.createElement('div');
  banner.id = 'phishguard-banner';
  banner.className = `phishguard-banner phishguard-${sanitize(results.level)}`;

  // ── Header row ────────────────────────────────────────────
  const header = document.createElement('div');
  header.className = 'pg-header';

  const iconSpan = document.createElement('span');
  iconSpan.className = 'pg-icon';
  iconSpan.textContent = icons[results.level] || '🛡️'; // enum value, safe

  const titleSpan = document.createElement('span');
  titleSpan.className = 'pg-title';
  titleSpan.textContent = titles[results.level] || 'PhishGuard'; // enum value, safe

  const scoreSpan = document.createElement('span');
  scoreSpan.className = 'pg-score';
  // results.score הוא number מחישוב פנימי - לא input חיצוני
  scoreSpan.textContent = `Score: ${Number(results.score) || 0}`;

  // VT status
  const vtSpan = document.createElement('span');
  if (results.vtScanned) {
    vtSpan.className = 'pg-vt-done';
    vtSpan.textContent = '✓ VirusTotal verified';
  } else if (results.links?.length > 0) {
    vtSpan.className = 'pg-vt-scanning';
    vtSpan.textContent = '⚡ Scanning links...';
  }

  const toggleBtn = document.createElement('button');
  toggleBtn.className = 'pg-toggle';
  toggleBtn.textContent = '▼ Details';

  const closeBtn = document.createElement('button');
  closeBtn.className = 'pg-close';
  closeBtn.textContent = '✕';
  closeBtn.setAttribute('aria-label', 'Close PhishGuard banner');

  header.append(iconSpan, titleSpan, scoreSpan, vtSpan, toggleBtn, closeBtn);

  // ── Details panel ─────────────────────────────────────────
  const details = document.createElement('div');
  details.id = 'phishguard-details';
  details.className = 'pg-details';
  details.style.display = 'none';

  const summaryDiv = document.createElement('div');
  summaryDiv.className = 'pg-summary';
  // results.summary מגיע מאנליזר פנימי, אבל sanitize בכל זאת
  summaryDiv.textContent = results.summary || summaries[results.level];

  details.appendChild(summaryDiv);

  // ── Findings ──────────────────────────────────────────────
  if (results.findings && results.findings.length > 0) {
    const findingsWrap = document.createElement('div');
    findingsWrap.className = 'pg-findings';

    const findingsTitle = document.createElement('strong');
    // רק מספר - בטוח
    findingsTitle.textContent = `Findings (${results.findings.length}):`;
    findingsWrap.appendChild(findingsTitle);

    results.findings.forEach(f => {
      const finding = document.createElement('div');
      finding.className = `pg-finding pg-finding-${sanitize(f.severity || 'medium')}`;

      const fIcon = document.createElement('span');
      fIcon.className = 'pg-finding-icon';
      // f.icon הוא emoji מה-analyzer שלנו - רק emoji chars
      // אבל sanitize בכל זאת למקרה
      fIcon.textContent = f.icon || '⚠️';

      const fText = document.createElement('span');
      fText.className = 'pg-finding-text';
      // 🔐 KEY: textContent - לא innerHTML - מונע XSS מטקסט ה-finding
      fText.textContent = f.text || '';

      const fBadge = document.createElement('span');
      fBadge.className = 'pg-finding-badge';
      fBadge.textContent = (f.severity || 'medium').toUpperCase();

      finding.append(fIcon, fText, fBadge);

      // 🔐 VT link - רק אם עבר validation מלא
      if (f.vtLink && isValidVTLink(f.vtLink)) {
        const vtLink = document.createElement('a');
        vtLink.href = f.vtLink; // כבר validated - רק virustotal.com
        vtLink.textContent = 'VT Report →';
        vtLink.className = 'pg-vt-link';
        vtLink.target = '_blank';
        vtLink.rel = 'noopener noreferrer'; // 🔐 מונע tab hijacking
        finding.appendChild(vtLink);
      }

      findingsWrap.appendChild(finding);
    });

    details.appendChild(findingsWrap);

  } else {
    const noFindings = document.createElement('div');
    noFindings.className = 'pg-no-findings';
    noFindings.textContent = '✅ No specific threats identified';
    details.appendChild(noFindings);
  }

  const footer = document.createElement('div');
  footer.className = 'pg-footer';
  footer.textContent = 'PhishGuard v2.0 · Paulo Monayer · SOC Portfolio';
  details.appendChild(footer);

  // ── Event listeners ───────────────────────────────────────
  closeBtn.addEventListener('click', () => banner.remove());
  toggleBtn.addEventListener('click', function() {
    const isOpen = details.style.display !== 'none';
    details.style.display = isOpen ? 'none' : 'block';
    this.textContent = isOpen ? '▼ Details' : '▲ Hide';
  });

  banner.append(header, details);
  return banner;
}

// ============================================================
// STEP 3 - Inject banner
// ============================================================
function injectBanner(results) {
  document.getElementById('phishguard-banner')?.remove();

  const banner = buildBanner(results);

  const containerSelectors = ['.a3s.aiL', '.a3s', '.ii.gt', '.adP', '.adn', '.ha', '[role="main"]'];
  for (const sel of containerSelectors) {
    const el = document.querySelector(sel);
    if (el) {
      (el.parentNode || el).insertBefore(banner, el);
      pgLog('Banner injected, level:', results.level);
      return;
    }
  }
  pgLog('WARNING: No container found');
}

// ============================================================
// STEP 4 - Run analysis
// ============================================================
function isEmailOpen() {
  const emailPatterns = [/#inbox\//, /#sent\//, /#all\//, /#spam\//, /#starred\//, /#label\//, /[?&]rm=/, /\/mail\/u\/\d+\/#/];
  return emailPatterns.some(p => p.test(location.href)) ||
         !!(document.querySelector('.hP') || document.querySelector('.a3s') || document.querySelector('.gD'));
}

function analyzeCurrentEmail() {
  if (!isEmailOpen()) return;

  const emailData = extractEmailData();

  if (!emailData.subject && !emailData.sender) {
    pgLog('No data yet, retrying...');
    setTimeout(analyzeCurrentEmail, 1500);
    return;
  }

  chrome.runtime.sendMessage({ action: 'analyze', emailData }, (response) => {
    if (chrome.runtime.lastError) {
      pgLog('Error:', chrome.runtime.lastError.message);
      return;
    }
    if (response?.results) {
      pgLog('Results:', response.results.level, 'score:', response.results.score);
      injectBanner(response.results);
    }
  });
}

// ============================================================
// STEP 5 - Listen for VT updates from background
// ============================================================
chrome.runtime.onMessage.addListener((message) => {
  if (message.action === 'vtResultsReady' && message.results) {
    pgLog('VT results ready, updating banner');
    injectBanner(message.results);
  }
});

// ============================================================
// STEP 6 - Watch Gmail navigation
// ============================================================
let lastUrl = location.href;
let analysisTimer = null;

const urlObserver = new MutationObserver(() => {
  const currentUrl = location.href;
  if (currentUrl !== lastUrl) {
    lastUrl = currentUrl;
    clearTimeout(analysisTimer);
    analysisTimer = setTimeout(analyzeCurrentEmail, 1500);
  }
});

urlObserver.observe(document.documentElement, { childList: true, subtree: true });

// Intercept history API
const _pushState = history.pushState.bind(history);
history.pushState = function(...args) {
  _pushState(...args);
  clearTimeout(analysisTimer);
  analysisTimer = setTimeout(analyzeCurrentEmail, 1500);
};

setTimeout(analyzeCurrentEmail, 2000);
setTimeout(analyzeCurrentEmail, 4000);

pgLog('✅ Content script loaded (security-hardened)');
