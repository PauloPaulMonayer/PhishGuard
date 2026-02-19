// ============================================================
// PhishGuard - VirusTotal API Integration
// ============================================================
// הקובץ הזה מנהל את כל התקשורת עם VirusTotal API.
//
// Flow:
//   URL → בדוק cache → אם יש: החזר מ-cache
//                    → אם אין: שלח ל-VT API → שמור ב-cache → החזר
//
// למה cache?
//   1. חוסך API calls (יש לנו רק 500/יום)
//   2. מהיר יותר - תוצאות מיידיות לURLs שנבדקו כבר
//   3. לא נבדוק את אותו URL פעמיים
// ============================================================

const VirusTotalAPI = {

  // Cache בזיכרון (נמחק כשהדפדפן נסגר)
  // מבנה: { 'url': { result, timestamp } }
  _cache: {},

  // תור בקשות - מונע חריגה מ-rate limit
  _queue: [],
  _isProcessing: false,
  _lastRequestTime: 0,

  // ============================================================
  // MAIN FUNCTION - בדוק URL ב-VirusTotal
  // ============================================================
  async checkUrl(url) {
    // 1. נרמל את ה-URL (הסר פרמטרים מיותרים)
    const normalizedUrl = this._normalizeUrl(url);
    if (!normalizedUrl) return null;

    // 2. בדוק cache
    const cached = this._getFromCache(normalizedUrl);
    if (cached) {
      console.log(`[VT] Cache hit for: ${normalizedUrl}`);
      return cached;
    }

    // 3. הוסף לתור ובצע בקשה
    return new Promise((resolve) => {
      this._queue.push({ url: normalizedUrl, resolve });
      this._processQueue();
    });
  },

  // ============================================================
  // QUEUE PROCESSOR - מבצע בקשות בהדרגה (rate limiting)
  // ============================================================
  async _processQueue() {
    if (this._isProcessing || this._queue.length === 0) return;
    this._isProcessing = true;

    while (this._queue.length > 0) {
      const item = this._queue.shift();

      // חכה אם צריך (rate limit: 4 req/min = 15s בין בקשות)
      const timeSinceLast = Date.now() - this._lastRequestTime;
      const waitTime = PhishGuardConfig.VT_RATE_LIMIT_MS - timeSinceLast;
      if (waitTime > 0 && this._lastRequestTime > 0) {
        console.log(`[VT] Rate limiting - waiting ${waitTime}ms`);
        await this._sleep(waitTime);
      }

      try {
        const result = await this._fetchFromVT(item.url);
        this._saveToCache(item.url, result);
        item.resolve(result);
      } catch (err) {
        console.error(`[VT] Error checking ${item.url}:`, err);
        item.resolve(null); // החזר null אם נכשל
      }

      this._lastRequestTime = Date.now();
    }

    this._isProcessing = false;
  },

  // ============================================================
  // API CALL - שולח URL ל-VirusTotal ומקבל תוצאה
  // ============================================================
  async _fetchFromVT(url) {
    const apiKey = PhishGuardConfig.VIRUSTOTAL_API_KEY;

    // VirusTotal API v3 - URL lookup
    // צריך להמיר את ה-URL ל-base64 (ללא padding)
    const urlId = btoa(url).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');

    const endpoint = `https://www.virustotal.com/api/v3/urls/${urlId}`;

    const controller = new AbortController();
    const timeoutId = setTimeout(
      () => controller.abort(),
      PhishGuardConfig.VT_TIMEOUT_MS
    );

    try {
      const response = await fetch(endpoint, {
        method: 'GET',
        headers: {
          'x-apikey': apiKey,
          'Accept': 'application/json'
        },
        signal: controller.signal
      });

      clearTimeout(timeoutId);

      // 404 = URL לא נבדק מעולם - שלח לניתוח ראשון
      if (response.status === 404) {
        return await this._submitUrlForAnalysis(url, apiKey);
      }

      if (!response.ok) {
        throw new Error(`VT API error: ${response.status}`);
      }

      const data = await response.json();
      return this._parseVTResponse(data, url);

    } catch (err) {
      clearTimeout(timeoutId);
      throw err;
    }
  },

  // ============================================================
  // SUBMIT NEW URL - שלח URL חדש לסריקה (לא קיים ב-VT)
  // ============================================================
  async _submitUrlForAnalysis(url, apiKey) {
    // POST /urls - שלח URL חדש לסריקה
    const formData = new FormData();
    formData.append('url', url);

    const submitResponse = await fetch('https://www.virustotal.com/api/v3/urls', {
      method: 'POST',
      headers: { 'x-apikey': apiKey },
      body: formData
    });

    if (!submitResponse.ok) {
      throw new Error(`VT Submit error: ${submitResponse.status}`);
    }

    const submitData = await submitResponse.json();
    const analysisId = submitData.data?.id;

    if (!analysisId) return null;

    // חכה לתוצאות (הסריקה לוקחת כמה שניות)
    await this._sleep(3000);

    // קבל תוצאות הסריקה
    const analysisResponse = await fetch(
      `https://www.virustotal.com/api/v3/analyses/${analysisId}`,
      { headers: { 'x-apikey': apiKey } }
    );

    if (!analysisResponse.ok) return null;

    const analysisData = await analysisResponse.json();
    return this._parseAnalysisResponse(analysisData, url);
  },

  // ============================================================
  // PARSE RESPONSE - המר תשובת VT לפורמט שלנו
  // ============================================================
  _parseVTResponse(data, url) {
    const stats = data.data?.attributes?.last_analysis_stats;
    if (!stats) return null;

    const malicious  = stats.malicious  || 0;
    const suspicious = stats.suspicious || 0;
    const harmless   = stats.harmless   || 0;
    const undetected = stats.undetected || 0;
    const total = malicious + suspicious + harmless + undetected;

    // חשב threat level
    let threatLevel = 'clean';
    if (malicious >= 3)                           threatLevel = 'malicious';
    else if (malicious >= 1 || suspicious >= 3)   threatLevel = 'suspicious';
    else if (suspicious >= 1)                     threatLevel = 'low-risk';

    return {
      url,
      malicious,
      suspicious,
      harmless,
      undetected,
      total,
      threatLevel,
      // אחוז מנועים שזיהו כ-malicious
      detectionRate: total > 0 ? Math.round((malicious / total) * 100) : 0,
      // קישור ישיר לתוצאות המלאות ב-VT
      vtLink: `https://www.virustotal.com/gui/url/${btoa(url).replace(/=/g, '')}`,
      source: 'virustotal',
      timestamp: Date.now()
    };
  },

  _parseAnalysisResponse(data, url) {
    const stats = data.data?.attributes?.stats;
    if (!stats) return null;
    // זהה ל-_parseVTResponse אבל עם מבנה שונה מעט
    return this._parseVTResponse({ data: { attributes: { last_analysis_stats: stats } } }, url);
  },

  // ============================================================
  // CACHE MANAGEMENT
  // ============================================================
  _getFromCache(url) {
    const cached = this._cache[url];
    if (!cached) return null;

    // Cache תקף ל-1 שעה
    const ONE_HOUR = 60 * 60 * 1000;
    if (Date.now() - cached.timestamp > ONE_HOUR) {
      delete this._cache[url];
      return null;
    }

    return cached;
  },

  _saveToCache(url, result) {
    if (result) {
      this._cache[url] = { ...result, timestamp: Date.now() };
    }
  },

  // ============================================================
  // BATCH CHECK - בדוק מספר URLs (עם מגבלה)
  // ============================================================
  async checkLinks(links) {
    if (!links || links.length === 0) return [];

    // הגבל למקסימום N לינקים למייל (לחסוך quota)
    const maxLinks = PhishGuardConfig.VT_MAX_LINKS_PER_EMAIL;

    // תעדף: קודם לינקים שנראים חשודים מהניתוח המקומי
    const prioritized = [...links]
      .filter(l => l.href && l.href.startsWith('http'))
      .slice(0, maxLinks);

    console.log(`[VT] Checking ${prioritized.length} links...`);

    const results = await Promise.all(
      prioritized.map(link => this.checkUrl(link.href))
    );

    return results.filter(Boolean); // הסר nulls
  },

  // ============================================================
  // SCORE CONTRIBUTION - כמה נקודות סיכון מוסיף VT
  // ============================================================
  calculateRiskScore(vtResults) {
    let score = 0;
    const findings = [];

    for (const result of vtResults) {
      if (!result) continue;

      if (result.threatLevel === 'malicious') {
        score += 60;
        findings.push({
          type: 'virustotal',
          severity: 'critical',
          icon: '🔴',
          text: `VirusTotal: ${result.malicious}/${result.total} engines flagged as MALICIOUS — ${result.url.substring(0, 50)}`,
          vtLink: result.vtLink
        });
      } else if (result.threatLevel === 'suspicious') {
        score += 35;
        findings.push({
          type: 'virustotal',
          severity: 'high',
          icon: '🟠',
          text: `VirusTotal: ${result.suspicious} engines flagged as suspicious — ${result.url.substring(0, 50)}`,
          vtLink: result.vtLink
        });
      } else if (result.threatLevel === 'low-risk') {
        score += 15;
        findings.push({
          type: 'virustotal',
          severity: 'medium',
          icon: '🟡',
          text: `VirusTotal: Low risk signals detected — ${result.url.substring(0, 50)}`,
          vtLink: result.vtLink
        });
      }
    }

    return { score, findings };
  },

  _sleep: (ms) => new Promise(resolve => setTimeout(resolve, ms)),

  _normalizeUrl(url) {
    try {
      const parsed = new URL(url);
      // התעלם מ-mailto, javascript:, data: וכו'
      if (!['http:', 'https:'].includes(parsed.protocol)) return null;
      return url;
    } catch {
      return null;
    }
  }
};
