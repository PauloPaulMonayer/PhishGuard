// ============================================================
// PhishGuard - Content Script
// ============================================================
// הסקריפט הזה רץ בתוך Gmail.
// הוא "קורא" את ה-DOM של Gmail, מחלץ מידע על המייל הפתוח,
// שולח לניתוח, ומציג את התוצאה למשתמש.
// ============================================================

// ----------------------------------------------------------------
// STEP 1: Wait for Gmail to fully load
// Gmail הוא SPA (Single Page App) - צריך לחכות שהתוכן יטען
// ----------------------------------------------------------------
function waitForElement(selector, timeout = 10000) {
  return new Promise((resolve, reject) => {
    const el = document.querySelector(selector);
    if (el) return resolve(el);

    const observer = new MutationObserver(() => {
      const el = document.querySelector(selector);
      if (el) {
        observer.disconnect();
        resolve(el);
      }
    });

    observer.observe(document.body, { childList: true, subtree: true });
    setTimeout(() => { observer.disconnect(); reject('Timeout'); }, timeout);
  });
}

// ----------------------------------------------------------------
// STEP 2: Extract email data from Gmail DOM
// Gmail משנה את ה-DOM שלו לעיתים קרובות, אז נשתמש בselectors מרובים
// ----------------------------------------------------------------
function extractEmailData() {
  const data = {
    subject: '',
    sender: '',
    body: '',
    links: []
  };

  // Subject - נושא המייל
  const subjectEl = document.querySelector('h2.hP') || 
                    document.querySelector('[data-legacy-thread-id] h2') ||
                    document.querySelector('.bog');
  if (subjectEl) data.subject = subjectEl.innerText || subjectEl.textContent;

  // Sender - השולח (הכתובת המלאה)
  // Gmail מציג את השם, אבל אנחנו רוצים את ה-email האמיתי
  const senderEl = document.querySelector('.gD') || 
                   document.querySelector('[email]') ||
                   document.querySelector('.go span[email]');
  if (senderEl) {
    data.sender = senderEl.getAttribute('email') || senderEl.innerText;
  }

  // Body - גוף המייל
  // .a3s = class של גוף המייל ב-Gmail
  const bodyEl = document.querySelector('.a3s.aiL') || 
                 document.querySelector('.a3s') ||
                 document.querySelector('[data-message-id] .ii.gt div');
  if (bodyEl) {
    data.body = bodyEl.innerText || bodyEl.textContent;

    // Link extraction - חלץ את כל הלינקים מגוף המייל
    const anchorTags = bodyEl.querySelectorAll('a[href]');
    anchorTags.forEach(a => {
      data.links.push({
        href: a.href,
        text: a.innerText || a.textContent
      });
    });
  }

  return data;
}

// ----------------------------------------------------------------
// STEP 3: Inject the PhishGuard banner into Gmail
// מוסיף banner בראש המייל עם תוצאות הניתוח
// ----------------------------------------------------------------
function injectBanner(results, emailContainer) {
  // הסר banner קיים (אם יש)
  const existing = document.getElementById('phishguard-banner');
  if (existing) existing.remove();

  const banner = document.createElement('div');
  banner.id = 'phishguard-banner';
  banner.className = `phishguard-banner phishguard-${results.level}`;

  // ---- Header ----
  const icons = { safe: '🛡️', suspicious: '⚠️', danger: '🚨' };
  const titles = { 
    safe: 'PhishGuard: Email Looks Safe', 
    suspicious: 'PhishGuard: Suspicious Email Detected', 
    danger: 'PhishGuard: High Risk - Possible Phishing!' 
  };

  banner.innerHTML = `
    <div class="pg-header">
      <span class="pg-icon">${icons[results.level]}</span>
      <span class="pg-title">${titles[results.level]}</span>
      <span class="pg-score">Risk Score: ${results.score}</span>
      <button class="pg-toggle" onclick="
        const details = document.getElementById('phishguard-details');
        details.style.display = details.style.display === 'none' ? 'block' : 'none';
        this.textContent = details.style.display === 'none' ? '▼ Details' : '▲ Hide';
      ">▼ Details</button>
      <button class="pg-close" onclick="document.getElementById('phishguard-banner').remove()">✕</button>
    </div>
    <div id="phishguard-details" style="display:none">
      <div class="pg-summary">${results.summary}</div>
      ${results.findings.length > 0 ? `
        <div class="pg-findings">
          <strong>Findings (${results.findings.length}):</strong>
          ${results.findings.map(f => `
            <div class="pg-finding pg-finding-${f.severity}">
              <span class="pg-finding-icon">${f.icon}</span>
              <span class="pg-finding-text">${f.text}</span>
              <span class="pg-finding-badge">${f.severity.toUpperCase()}</span>
            </div>
          `).join('')}
        </div>
      ` : '<div class="pg-no-findings">✅ No specific threats identified</div>'}
      <div class="pg-footer">
        PhishGuard v1.0 | Always verify suspicious emails independently
      </div>
    </div>
  `;

  // הכנס את ה-banner לפני גוף המייל
  emailContainer.parentNode.insertBefore(banner, emailContainer);
}

// ----------------------------------------------------------------
// STEP 4: Send data to background for analysis
// שולחים לbackground.js שיריץ את הניתוח ויחזיר תוצאות
// ----------------------------------------------------------------
function analyzeCurrentEmail() {
  const emailData = extractEmailData();
  
  // בדוק שיש מה לנתח
  if (!emailData.subject && !emailData.sender && !emailData.body) {
    console.log('[PhishGuard] No email data found, waiting...');
    return;
  }

  // שלח לbackground.js לניתוח
  chrome.runtime.sendMessage(
    { action: 'analyze', emailData },
    (response) => {
      if (chrome.runtime.lastError) {
        console.error('[PhishGuard] Error:', chrome.runtime.lastError);
        return;
      }

      if (response && response.results) {
        // מצא את container המייל
        const emailContainer = document.querySelector('.a3s.aiL') || 
                               document.querySelector('.a3s');
        if (emailContainer) {
          injectBanner(response.results, emailContainer);
          
          // עדכן badge על אייקון התוסף
          chrome.runtime.sendMessage({
            action: 'updateBadge',
            level: response.results.level,
            score: response.results.score
          });
        }
      }
    }
  );
}

// ----------------------------------------------------------------
// STEP 5: Watch for Gmail navigation (opening different emails)
// Gmail לא reload את הדף - אנחנו חייבים לזהות כשמייל חדש נפתח
// ----------------------------------------------------------------
let lastUrl = location.href;
let analysisTimer = null;

const urlObserver = new MutationObserver(() => {
  const currentUrl = location.href;
  
  // בדוק אם ה-URL השתנה (= מייל חדש נפתח)
  if (currentUrl !== lastUrl) {
    lastUrl = currentUrl;
    
    // Gmail לוקח קצת זמן לטעון את המייל
    // נחכה 1.5 שניות ואז ננתח
    clearTimeout(analysisTimer);
    analysisTimer = setTimeout(() => {
      if (currentUrl.includes('mail.google.com') && 
          (currentUrl.includes('#inbox/') || currentUrl.includes('#all/'))) {
        analyzeCurrentEmail();
      }
    }, 1500);
  }
});

// התחל לצפות בשינויי URL
urlObserver.observe(document.body, { childList: true, subtree: true });

// ניתוח ראשוני בטעינה
setTimeout(analyzeCurrentEmail, 2000);

console.log('[PhishGuard] Content script loaded and watching Gmail 👁️');
