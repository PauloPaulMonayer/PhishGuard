// ============================================================
// PhishGuard - Core Analysis Engine
// ============================================================
// זה הלב של התוסף - כל לוגיקת הזיהוי נמצאת כאן
// כל פונקציה מחזירה { score, findings } 
// score = כמה נקודות סיכון (יותר = מסוכן יותר)
// ============================================================

const PhishAnalyzer = {

  // ------------------------------------------------------------
  // SUSPICIOUS KEYWORDS - מילים שמופיעות הרבה בפישינג
  // ------------------------------------------------------------
  PHISH_KEYWORDS: {
    urgent: {
      words: ['urgent', 'immediately', 'act now', 'expire', 'suspended', 
              'verify now', 'confirm now', 'limited time', 'final notice',
              'last chance', 'account disabled', 'unusual activity'],
      score: 15,
      label: 'Urgency Tactics'
    },
    credentials: {
      words: ['password', 'username', 'login', 'sign in', 'credentials',
              'enter your', 'confirm your identity', 'verify your account',
              'update your information', 'billing information'],
      score: 20,
      label: 'Credential Harvesting'
    },
    financial: {
      words: ['bank account', 'credit card', 'wire transfer', 'payment required',
              'invoice attached', 'refund', 'prize', 'winner', 'lottery',
              'inheritance', 'million dollars', 'bitcoin'],
      score: 25,
      label: 'Financial Scam'
    },
    threats: {
      words: ['your account will be closed', 'legal action', 'suspended',
              'blocked', 'unauthorized access', 'hacked', 'compromised'],
      score: 20,
      label: 'Threats & Fear'
    }
  },

  // ------------------------------------------------------------
  // KNOWN BRAND SPOOFING TARGETS
  // מותגים שמתחזים אליהם הכי הרבה
  // ------------------------------------------------------------
  SPOOFED_BRANDS: [
    { name: 'paypal',     legit: ['paypal.com'] },
    { name: 'amazon',     legit: ['amazon.com', 'amazon.co.uk', 'amazon.de'] },
    { name: 'google',     legit: ['google.com', 'accounts.google.com'] },
    { name: 'microsoft',  legit: ['microsoft.com', 'live.com', 'outlook.com'] },
    { name: 'apple',      legit: ['apple.com', 'icloud.com'] },
    { name: 'netflix',    legit: ['netflix.com'] },
    { name: 'facebook',   legit: ['facebook.com', 'fb.com'] },
    { name: 'instagram',  legit: ['instagram.com'] },
    { name: 'dropbox',    legit: ['dropbox.com'] },
    { name: 'chase',      legit: ['chase.com'] },
    { name: 'wellsfargo', legit: ['wellsfargo.com'] },
    { name: 'docusign',   legit: ['docusign.com', 'docusign.net'] },
    { name: 'fedex',      legit: ['fedex.com'] },
    { name: 'dhl',        legit: ['dhl.com'] },
    { name: 'ups',        legit: ['ups.com'] },
  ],

  // ------------------------------------------------------------
  // SUSPICIOUS TLDs - סיומות דומיין חשודות
  // ------------------------------------------------------------
  SUSPICIOUS_TLDS: ['.xyz', '.top', '.click', '.loan', '.work', '.gq', 
                    '.ml', '.cf', '.tk', '.pw', '.cc', '.su'],

  // ------------------------------------------------------------
  // URL SHORTENERS - שירותי קיצור URL (מסתירים יעד אמיתי)
  // ------------------------------------------------------------
  URL_SHORTENERS: ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly',
                   'short.link', 'rebrand.ly', 'tiny.cc', 'is.gd'],

  // ============================================================
  // MAIN ANALYSIS FUNCTION
  // קוראים לזה עם נתוני המייל, מקבלים חוות דעת
  // ============================================================
  analyze(emailData) {
    const results = {
      score: 0,          // total risk score
      level: 'safe',     // safe | suspicious | danger
      findings: [],      // רשימת ממצאים
      summary: '',       // תקציר קצר
      details: {}        // פירוט לכל בדיקה
    };

    // הרץ כל בדיקה ואסוף ממצאים
    const senderResult   = this.analyzeSender(emailData.sender, emailData.subject);
    const keywordResult  = this.analyzeKeywords(emailData.body, emailData.subject);
    const linkResult     = this.analyzeLinks(emailData.links);
    const spoofResult    = this.checkBrandSpoofing(emailData.sender, emailData.subject, emailData.body);

    // צבור ציונים
    results.score += senderResult.score;
    results.score += keywordResult.score;
    results.score += linkResult.score;
    results.score += spoofResult.score;

    // אסוף ממצאים
    results.findings = [
      ...senderResult.findings,
      ...keywordResult.findings,
      ...linkResult.findings,
      ...spoofResult.findings
    ];

    // שמור פירוט
    results.details = { senderResult, keywordResult, linkResult, spoofResult };

    // קבע רמת סיכון
    if (results.score >= 50) {
      results.level = 'danger';
      results.summary = '🔴 HIGH RISK: This email shows multiple phishing indicators';
    } else if (results.score >= 25) {
      results.level = 'suspicious';
      results.summary = '🟡 SUSPICIOUS: This email has some warning signs';
    } else {
      results.level = 'safe';
      results.summary = '🟢 LOOKS SAFE: No major phishing indicators detected';
    }

    return results;
  },

  // ============================================================
  // SENDER ANALYSIS
  // בודק אם כתובת השולח חשודה
  // ============================================================
  analyzeSender(sender, subject) {
    const result = { score: 0, findings: [] };
    if (!sender) return result;

    const senderLower = sender.toLowerCase();

    // 1. חלץ את ה-domain מהמייל
    const domainMatch = senderLower.match(/@([^>]+)/);
    if (!domainMatch) return result;
    const domain = domainMatch[1].trim();

    // 2. בדוק TLD חשוד
    const hasSuspiciousTLD = this.SUSPICIOUS_TLDS.some(tld => domain.endsWith(tld));
    if (hasSuspiciousTLD) {
      result.score += 30;
      result.findings.push({
        type: 'sender',
        severity: 'high',
        icon: '⚠️',
        text: `Suspicious domain TLD: ${domain}`
      });
    }

    // 3. בדוק אם ה-domain ארוך מאוד (סימן רע)
    if (domain.length > 40) {
      result.score += 20;
      result.findings.push({
        type: 'sender',
        severity: 'medium',
        icon: '⚠️',
        text: `Unusually long domain name (possible obfuscation): ${domain}`
      });
    }

    // 4. בדוק מספרים בדומיין (paypa1.com)
    if (/\d/.test(domain.split('.')[0])) {
      result.score += 15;
      result.findings.push({
        type: 'sender',
        severity: 'medium',
        icon: '🔢',
        text: `Domain contains numbers (possible typosquatting): ${domain}`
      });
    }

    // 5. בדוק מקפים מרובים בדומיין (secure-paypal-login.com)
    const domainParts = domain.split('.')[0];
    if ((domainParts.match(/-/g) || []).length >= 2) {
      result.score += 15;
      result.findings.push({
        type: 'sender',
        severity: 'medium',
        icon: '🔗',
        text: `Multiple hyphens in domain (phishing pattern): ${domain}`
      });
    }

    return result;
  },

  // ============================================================
  // KEYWORD ANALYSIS
  // מחפש מילות מפתח של פישינג בגוף ובנושא המייל
  // ============================================================
  analyzeKeywords(body, subject) {
    const result = { score: 0, findings: [] };
    const text = ((body || '') + ' ' + (subject || '')).toLowerCase();

    for (const [category, data] of Object.entries(this.PHISH_KEYWORDS)) {
      const foundWords = data.words.filter(word => text.includes(word.toLowerCase()));
      
      if (foundWords.length > 0) {
        // יותר מילות מפתח = ציון יותר גבוה (עד פי 2)
        const multiplier = Math.min(foundWords.length, 2);
        result.score += data.score * multiplier;
        
        result.findings.push({
          type: 'keyword',
          severity: foundWords.length >= 2 ? 'high' : 'medium',
          icon: '🚩',
          text: `${data.label}: Found "${foundWords.slice(0, 3).join('", "')}"`,
          words: foundWords
        });
      }
    }

    return result;
  },

  // ============================================================
  // LINK ANALYSIS
  // בודק את כל הלינקים במייל
  // ============================================================
  analyzeLinks(links) {
    const result = { score: 0, findings: [] };
    if (!links || links.length === 0) return result;

    let httpLinks = 0;
    let shortenerLinks = 0;
    let mismatchLinks = 0;
    let suspiciousDomains = 0;

    links.forEach(link => {
      const url = (link.href || '').toLowerCase();
      const displayText = (link.text || '').toLowerCase();

      // בדוק HTTP (לא HTTPS)
      if (url.startsWith('http://')) {
        httpLinks++;
      }

      // בדוק URL מקצר
      if (this.URL_SHORTENERS.some(s => url.includes(s))) {
        shortenerLinks++;
      }

      // בדוק חוסר התאמה בין טקסט לינק לURL (super dangerous!)
      // לדוגמה: "click paypal.com" אבל הלינק הולך ל-evil.com
      if (displayText.includes('paypal') && !url.includes('paypal.com')) {
        mismatchLinks++;
      }
      if (displayText.includes('amazon') && !url.includes('amazon.com')) {
        mismatchLinks++;
      }
      if (displayText.includes('google') && !url.includes('google.com')) {
        mismatchLinks++;
      }

      // בדוק TLD חשוד בלינקים
      if (this.SUSPICIOUS_TLDS.some(tld => {
        try { return new URL(url).hostname.endsWith(tld); } catch { return false; }
      })) {
        suspiciousDomains++;
      }
    });

    // הוסף ממצאים
    if (httpLinks > 0) {
      result.score += httpLinks * 10;
      result.findings.push({
        type: 'link',
        severity: 'medium',
        icon: '🔓',
        text: `${httpLinks} non-HTTPS link(s) found (unencrypted, easier to intercept)`
      });
    }

    if (shortenerLinks > 0) {
      result.score += shortenerLinks * 20;
      result.findings.push({
        type: 'link',
        severity: 'high',
        icon: '🔗',
        text: `${shortenerLinks} shortened URL(s) detected (hides real destination)`
      });
    }

    if (mismatchLinks > 0) {
      result.score += mismatchLinks * 35;
      result.findings.push({
        type: 'link',
        severity: 'critical',
        icon: '🎭',
        text: `${mismatchLinks} link(s) where display text doesn't match actual URL (masking attack!)`
      });
    }

    if (suspiciousDomains > 0) {
      result.score += suspiciousDomains * 25;
      result.findings.push({
        type: 'link',
        severity: 'high',
        icon: '🌐',
        text: `${suspiciousDomains} link(s) pointing to suspicious domains`
      });
    }

    return result;
  },

  // ============================================================
  // BRAND SPOOFING CHECK
  // בודק אם מישהו מתחזה למותג מוכר
  // ============================================================
  checkBrandSpoofing(sender, subject, body) {
    const result = { score: 0, findings: [] };
    const text = ((sender || '') + ' ' + (subject || '') + ' ' + (body || '')).toLowerCase();
    const senderLower = (sender || '').toLowerCase();

    for (const brand of this.SPOOFED_BRANDS) {
      // בדוק אם המייל מזכיר את המותג
      if (!text.includes(brand.name)) continue;

      // בדוק אם השולח הוא דומיין לגיטימי של המותג
      const isLegitSender = brand.legit.some(legit => senderLower.includes(legit));
      
      if (!isLegitSender) {
        result.score += 40;
        result.findings.push({
          type: 'spoofing',
          severity: 'critical',
          icon: '🎭',
          text: `Possible ${brand.name.toUpperCase()} impersonation! ` +
                `Email mentions ${brand.name} but sender is not from official domain ` +
                `(${brand.legit.join(' or ')})`
        });
      }
    }

    return result;
  }

};

// Export למשתמשים אחרים בפרויקט
if (typeof module !== 'undefined') module.exports = PhishAnalyzer;
