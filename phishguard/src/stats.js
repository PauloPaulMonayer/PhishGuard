// ============================================================
// PhishGuard - Statistics Engine
// ============================================================
// עוקב אחרי כל מיילים שנותחו ושומר היסטוריה.
//
// מה נשמר:
//   - סה"כ מיילים שנותחו
//   - כמה נמצאו safe / suspicious / danger
//   - כמה איומים זוהו ע"י VirusTotal
//   - היסטוריה יומית (ל-30 יום)
//   - הגנות הכי חמורות שנמצאו
// ============================================================

const PhishStats = {

  // ============================================================
  // RECORD - שמור תוצאת ניתוח חדשה
  // ============================================================
  async record(analysisResult, emailData) {
    const stats = await this._load();

    // עדכן counters כלליים
    stats.total++;
    stats.byLevel[analysisResult.level] = (stats.byLevel[analysisResult.level] || 0) + 1;

    // עדכן VirusTotal counter
    const vtFindings = analysisResult.findings.filter(f => f.type === 'virustotal');
    if (vtFindings.length > 0) {
      stats.vtThreatsFound = (stats.vtThreatsFound || 0) + vtFindings.length;
    }

    // שמור היסטוריה יומית
    const today = this._getDateKey();
    if (!stats.daily[today]) {
      stats.daily[today] = { total: 0, safe: 0, suspicious: 0, danger: 0, vtThreats: 0 };
    }
    stats.daily[today].total++;
    stats.daily[today][analysisResult.level]++;
    if (vtFindings.length > 0) stats.daily[today].vtThreats += vtFindings.length;

    // שמור top threat (הכי מסוכן שנמצא)
    if (analysisResult.level === 'danger' && analysisResult.score > (stats.worstScore || 0)) {
      stats.worstScore = analysisResult.score;
      stats.worstEmail = {
        subject: (emailData.subject || 'Unknown').substring(0, 60),
        sender:  emailData.sender || 'Unknown',
        score:   analysisResult.score,
        date:    new Date().toLocaleDateString()
      };
    }

    // נקה ימים ישנים (מעל 30 יום)
    stats.daily = this._pruneOldDays(stats.daily);

    // שמור
    await this._save(stats);
    return stats;
  },

  // ============================================================
  // GET SUMMARY - קבל סיכום סטטיסטיקות
  // ============================================================
  async getSummary() {
    const stats = await this._load();

    const today     = this._getDateKey();
    const thisWeek  = this._getWeekKeys();

    // חשב היסטוריה שבועית
    let weekTotal = 0, weekDanger = 0, weekVtThreats = 0;
    for (const key of thisWeek) {
      const day = stats.daily[key];
      if (day) {
        weekTotal     += day.total;
        weekDanger    += day.danger || 0;
        weekVtThreats += day.vtThreats || 0;
      }
    }

    return {
      // כלכלי
      allTime: {
        total:     stats.total || 0,
        safe:      stats.byLevel?.safe || 0,
        suspicious:stats.byLevel?.suspicious || 0,
        danger:    stats.byLevel?.danger || 0,
        vtThreats: stats.vtThreatsFound || 0,
      },
      // שבוע זה
      thisWeek: {
        total:    weekTotal,
        danger:   weekDanger,
        vtThreats:weekVtThreats,
      },
      // היום
      today: {
        total:    stats.daily[today]?.total || 0,
        danger:   stats.daily[today]?.danger || 0,
      },
      // הכי מסוכן שנמצא
      worstEmail: stats.worstEmail || null,
      // נתוני גרף (7 ימים אחרונים)
      chart: this._buildChartData(stats.daily),
    };
  },

  // ============================================================
  // CHART DATA - 7 ימים אחרונים לגרף
  // ============================================================
  _buildChartData(daily) {
    const days = [];
    for (let i = 6; i >= 0; i--) {
      const date = new Date();
      date.setDate(date.getDate() - i);
      const key = this._dateToKey(date);
      const day = daily[key] || { total: 0, danger: 0, suspicious: 0, safe: 0 };
      days.push({
        label: date.toLocaleDateString('en', { weekday: 'short' }),
        total: day.total,
        danger: day.danger || 0,
        suspicious: day.suspicious || 0,
        safe: day.safe || 0,
      });
    }
    return days;
  },

  // ============================================================
  // RESET - מחק את כל הסטטיסטיקות
  // ============================================================
  async reset() {
    await this._save(this._defaultStats());
  },

  // ============================================================
  // INTERNAL HELPERS
  // ============================================================
  async _load() {
    return new Promise(resolve => {
      chrome.storage.local.get('phishStats', data => {
        resolve(data.phishStats || this._defaultStats());
      });
    });
  },

  async _save(stats) {
    return new Promise(resolve => {
      chrome.storage.local.set({ phishStats: stats }, resolve);
    });
  },

  _defaultStats() {
    return {
      total: 0,
      byLevel: { safe: 0, suspicious: 0, danger: 0 },
      vtThreatsFound: 0,
      daily: {},
      worstScore: 0,
      worstEmail: null,
    };
  },

  _getDateKey() {
    return this._dateToKey(new Date());
  },

  _dateToKey(date) {
    return date.toISOString().split('T')[0]; // "2024-01-15"
  },

  _getWeekKeys() {
    const keys = [];
    for (let i = 0; i < 7; i++) {
      const d = new Date();
      d.setDate(d.getDate() - i);
      keys.push(this._dateToKey(d));
    }
    return keys;
  },

  _pruneOldDays(daily) {
    const cutoff = new Date();
    cutoff.setDate(cutoff.getDate() - PhishGuardConfig.STATS_HISTORY_DAYS);
    const cutoffKey = this._dateToKey(cutoff);

    const pruned = {};
    for (const [key, val] of Object.entries(daily)) {
      if (key >= cutoffKey) pruned[key] = val;
    }
    return pruned;
  }
};
