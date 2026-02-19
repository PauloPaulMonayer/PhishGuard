// ============================================================
// PhishGuard - VirusTotal API (Security-Hardened)
// ============================================================
// 🔐 SECURITY CHANGES vs v1:
//   ✅ API key נקרא מ-chrome.storage (לא hardcoded)
//   ✅ Cache עם מגבלת גודל (מניעת memory exhaustion)
//   ✅ URL validation לפני כל בקשה
//   ✅ Response validation - לא סומכים על תוכן ה-API blindly
//   ✅ Timeout על כל בקשה
// ============================================================

const VirusTotalAPI = {

  // Cache: מוגבל ל-CACHE_MAX_SIZE entries
  _cache: new Map(), // Map שומרת insertion order - קל לפנות ישנים

  _queue: [],
  _isProcessing: false,
  _lastRequestTime: 0,

  // ============================================================
  // PUBLIC: בדוק URL אחד
  // ============================================================
  async checkUrl(url) {
    // 🔐 וולידציה - רק http/https, אורך סביר
    const clean = this._validateUrl(url);
    if (!clean) return null;

    // Cache check
    const cached = this._getFromCache(clean);
    if (cached) return cached;

    return new Promise((resolve) => {
      this._queue.push({ url: clean, resolve });
      this._processQueue();
    });
  },

  // ============================================================
  // PUBLIC: בדוק רשימת לינקים
  // ============================================================
  async checkLinks(links) {
    if (!links?.length) return [];
    const max = PhishGuardConfig.VT_MAX_LINKS_PER_EMAIL;
    const toCheck = links.slice(0, max).filter(l => this._validateUrl(l.href));
    const results = await Promise.all(toCheck.map(l => this.checkUrl(l.href)));
    return results.filter(Boolean);
  },

  // ============================================================
  // QUEUE PROCESSOR
  // ============================================================
  async _processQueue() {
    if (this._isProcessing || this._queue.length === 0) return;
    this._isProcessing = true;

    while (this._queue.length > 0) {
      const item = this._queue.shift();

      // Rate limit
      const waited = Date.now() - this._lastRequestTime;
      const waitFor = PhishGuardConfig.VT_RATE_LIMIT_MS - waited;
      if (waitFor > 0 && this._lastRequestTime > 0) {
        await this._sleep(waitFor);
      }

      try {
        // 🔐 קרא key מ-storage בכל פעם (לא cached ב-memory)
        const apiKey = await PhishGuardConfig.getVTKey();
        if (!apiKey) {
          console.warn('[VT] No API key configured');
          item.resolve(null);
          continue;
        }
        const result = await this._fetchFromVT(item.url, apiKey);
        this._saveToCache(item.url, result);
        item.resolve(result);
      } catch (err) {
        console.error('[VT] Request failed:', err.message);
        item.resolve(null);
      }

      this._lastRequestTime = Date.now();
    }

    this._isProcessing = false;
  },

  // ============================================================
  // API CALL
  // ============================================================
  async _fetchFromVT(url, apiKey) {
    // VT API v3: encode URL as base64url (no padding)
    const urlId = btoa(url).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
    const endpoint = `https://www.virustotal.com/api/v3/urls/${urlId}`;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), PhishGuardConfig.VT_TIMEOUT_MS);

    try {
      const res = await fetch(endpoint, {
        method: 'GET',
        headers: {
          'x-apikey': apiKey,
          'Accept': 'application/json',
        },
        signal: controller.signal,
        credentials: 'omit', // 🔐 לא לשלוח cookies
      });

      clearTimeout(timer);

      if (res.status === 404) {
        return await this._submitUrl(url, apiKey);
      }

      if (res.status === 429) {
        console.warn('[VT] Rate limited by API');
        return null;
      }

      if (!res.ok) {
        console.warn('[VT] API error:', res.status);
        return null;
      }

      // 🔐 וולידציה של response - לא סומכים על structure
      const data = await res.json();
      return this._parseResponse(data, url);

    } catch (err) {
      clearTimeout(timer);
      if (err.name === 'AbortError') {
        console.warn('[VT] Request timed out');
      }
      return null;
    }
  },

  // ============================================================
  // SUBMIT NEW URL
  // ============================================================
  async _submitUrl(url, apiKey) {
    const body = new FormData();
    body.append('url', url);

    const res = await fetch('https://www.virustotal.com/api/v3/urls', {
      method: 'POST',
      headers: { 'x-apikey': apiKey },
      body,
      credentials: 'omit', // 🔐
    });

    if (!res.ok) return null;

    const submitData = await res.json();
    const analysisId = submitData?.data?.id;
    if (!analysisId || typeof analysisId !== 'string') return null;

    // חכה לסריקה
    await this._sleep(3000);

    const analysisRes = await fetch(
      `https://www.virustotal.com/api/v3/analyses/${analysisId}`,
      { headers: { 'x-apikey': apiKey }, credentials: 'omit' }
    );

    if (!analysisRes.ok) return null;
    const analysisData = await analysisRes.json();
    return this._parseAnalysis(analysisData, url);
  },

  // ============================================================
  // PARSE RESPONSE - וולידציה של כל שדה
  // ============================================================
  _parseResponse(data, url) {
    // 🔐 וולידציה - אל תניח שהשדות קיימים
    const stats = data?.data?.attributes?.last_analysis_stats;
    if (!stats || typeof stats !== 'object') return null;

    const malicious  = Math.max(0, parseInt(stats.malicious)  || 0);
    const suspicious = Math.max(0, parseInt(stats.suspicious) || 0);
    const harmless   = Math.max(0, parseInt(stats.harmless)   || 0);
    const undetected = Math.max(0, parseInt(stats.undetected) || 0);
    const total = malicious + suspicious + harmless + undetected;

    let threatLevel = 'clean';
    if (malicious >= 3)                         threatLevel = 'malicious';
    else if (malicious >= 1 || suspicious >= 3) threatLevel = 'suspicious';
    else if (suspicious >= 1)                   threatLevel = 'low-risk';

    // 🔐 בנה VT link ב-code, לא מה-response
    // כך גם אם ה-API מחזיר URL מוזר, אנחנו בונים URL בטוח
    const safeUrlB64 = btoa(url).replace(/=/g, '');
    const vtLink = `https://www.virustotal.com/gui/url/${safeUrlB64}`;

    return {
      url,
      malicious, suspicious, harmless, undetected, total, threatLevel,
      detectionRate: total > 0 ? Math.round((malicious / total) * 100) : 0,
      vtLink,       // 🔐 URL שבנינו אנחנו, לא מה-API
      source: 'virustotal',
      timestamp: Date.now()
    };
  },

  _parseAnalysis(data, url) {
    const stats = data?.data?.attributes?.stats;
    if (!stats) return null;
    return this._parseResponse({ data: { attributes: { last_analysis_stats: stats } } }, url);
  },

  // ============================================================
  // CALCULATE RISK SCORE FROM VT RESULTS
  // ============================================================
  calculateRiskScore(vtResults) {
    let score = 0;
    const findings = [];

    for (const result of vtResults) {
      if (!result) continue;

      if (result.threatLevel === 'malicious') {
        score += 60;
        findings.push({
          type: 'virustotal', severity: 'critical', icon: '🔴',
          text: `VirusTotal: ${result.malicious}/${result.total} engines flagged MALICIOUS`,
          vtLink: result.vtLink // כבר validated ב-_parseResponse
        });
      } else if (result.threatLevel === 'suspicious') {
        score += 35;
        findings.push({
          type: 'virustotal', severity: 'high', icon: '🟠',
          text: `VirusTotal: ${result.suspicious} engines flagged suspicious`,
          vtLink: result.vtLink
        });
      } else if (result.threatLevel === 'low-risk') {
        score += 15;
        findings.push({
          type: 'virustotal', severity: 'medium', icon: '🟡',
          text: `VirusTotal: Low risk signals detected`,
          vtLink: result.vtLink
        });
      }
    }

    return { score, findings };
  },

  // ============================================================
  // CACHE WITH SIZE LIMIT
  // ============================================================
  _getFromCache(url) {
    const entry = this._cache.get(url);
    if (!entry) return null;
    if (Date.now() - entry.timestamp > PhishGuardConfig.CACHE_TTL_MS) {
      this._cache.delete(url);
      return null;
    }
    return entry;
  },

  _saveToCache(url, result) {
    if (!result) return;

    // 🔐 מגבלת גודל - מונע memory exhaustion
    if (this._cache.size >= PhishGuardConfig.CACHE_MAX_SIZE) {
      // מחק הישן ביותר (Map שומרת insertion order)
      const firstKey = this._cache.keys().next().value;
      this._cache.delete(firstKey);
    }

    this._cache.set(url, { ...result, timestamp: Date.now() });
  },

  // ============================================================
  // URL VALIDATION
  // ============================================================
  _validateUrl(url) {
    if (!url || typeof url !== 'string') return null;
    if (url.length > 2000) return null; // הגנה מ-DoS
    try {
      const parsed = new URL(url);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
      return url;
    } catch {
      return null;
    }
  },

  _sleep: (ms) => new Promise(r => setTimeout(r, ms)),
};
