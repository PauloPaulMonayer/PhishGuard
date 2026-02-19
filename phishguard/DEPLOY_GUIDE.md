# 🚀 PhishGuard - Chrome Web Store Deploy Guide

## לפני ה-Deploy: Checklist

### 🔐 אבטחה (חשוב!)
```
⬜  הוצא את ה-API key מ-config.js
    → במקום key ישיר, תשקול לבקש מהמשתמש להכניס key משלו
    → או: שים key ב-environment שלך ולא ב-code
⬜  הוסף src/config.js ל-.gitignore
⬜  בדוק שאין credentials ב-git history
```

---

## שלב 1 - הכן את התמונות הנדרשות

Chrome Web Store דורש:
```
icon128.png          ✅ כבר יש (128x128)
screenshot_1.png     ← צילום מסך של התוסף ב-Gmail (1280x800 או 640x400)
screenshot_2.png     ← צילום מסך של ה-Popup
promotional_tile.png ← 440x280 px (תמונה שיווקית)
```

### איך לצלם screenshot מושלם:
1. פתח Gmail עם מייל חשוד (או תשתמש ב-demo)
2. פתח DevTools → Ctrl+Shift+M (mobile view) → קבע 1280x800
3. צלם עם Ctrl+Shift+P → "Screenshot"

---

## שלב 2 - הכן את store listing

### שם התוסף:
```
PhishGuard - Email Phishing Detector
```

### תיאור קצר (132 תווים max):
```
Real-time phishing detection for Gmail. Analyzes emails for spoofed senders, 
suspicious links, and threat patterns using VirusTotal.
```

### תיאור מלא:
```
🛡️ PhishGuard - AI-Powered Phishing Protection for Gmail

PhishGuard automatically analyzes every email you open in Gmail and alerts 
you to potential phishing attacks before you click anything dangerous.

🔍 WHAT IT DETECTS:
• Brand impersonation (PayPal, Amazon, Google, Microsoft, Apple + 10 more)
• Suspicious links verified by VirusTotal (70+ security engines)
• Urgency tactics and credential harvesting language
• Typosquatting domains (paypa1.com, amaz0n.com)
• URL shorteners hiding malicious destinations

⚡ HOW IT WORKS:
1. You open an email in Gmail
2. PhishGuard analyzes the sender, subject, body and all links
3. Dangerous emails show a RED warning banner
4. Suspicious links are checked against VirusTotal's database
5. Your extension icon shows a risk badge (OK / ⚠ / !)

📊 STATISTICS DASHBOARD:
Track how many phishing emails were caught this week, today, and all-time. 
See a 7-day activity chart and your most dangerous email detected.

🔒 PRIVACY:
• All local analysis runs entirely in your browser
• Only suspicious links are sent to VirusTotal for verification
• No email content is sent to any external server
• No account required

👨‍💻 Built by Paulo Monayer as a cybersecurity portfolio project.
```

### קטגוריה:
```
Productivity > Security
```

---

## שלב 3 - יצור ZIP לאפלוד

```bash
# הסר dev files
rm -f phishguard/demo.html
rm -f phishguard/src/config.js  ← אם שמת key בתוכו!

# צור ZIP
zip -r phishguard_store.zip phishguard/ \
  --exclude "*.DS_Store" \
  --exclude "*/.git/*" \
  --exclude "*/node_modules/*"
```

**חשוב:** ה-ZIP צריך להכיל את התיקייה עצמה, כך שב-root יהיה `manifest.json`.

---

## שלב 4 - Chrome Web Store Developer Dashboard

### 4.1 - הירשם כ-Developer
```
1. לך ל: https://chrome.google.com/webstore/devconsole
2. לחץ "New Developer Account"  
3. שלם $5 (חד פעמי, כרטיס אשראי)
4. קבל confirmation במייל
```

### 4.2 - העלה את התוסף
```
1. לחץ "New Item"
2. העלה את phishguard_store.zip
3. Chrome יטען אוטומטית את manifest.json
```

### 4.3 - מלא את Store Listing
```
Tab: Store listing
├── Product name: PhishGuard - Email Phishing Detector
├── Summary: [תיאור קצר מלמעלה]
├── Description: [תיאור מלא מלמעלה]
├── Category: Productivity
├── Language: English
└── Screenshots: העלה 1-5 תמונות
```

### 4.4 - Privacy tab
```
⬜ Single purpose: "Analyzes Gmail emails for phishing threats"
⬜ Permission justifications:
   - activeTab: "Required to read Gmail email content for analysis"
   - storage: "Required to save analysis results and statistics"
   - host_permissions (mail.google.com): "Required to inject analysis UI into Gmail"
   - host_permissions (virustotal.com): "Required to check URLs against VirusTotal threat database"
```

### 4.5 - Submit for review
```
⬜ לחץ "Submit for review"
⬜ זמן ה-review: בדרך כלל 1-3 ימי עסקים
⬜ תקבל אימייל כשיאושר או אם יש שאלות
```

---

## שלב 5 - אחרי האישור

### Link לשים ב-CV:
```
https://chrome.google.com/webstore/detail/phishguard/[YOUR_EXTENSION_ID]
```

### מה לרשום ב-CV ו-LinkedIn:
```
PhishGuard - Chrome Extension (Published on Chrome Web Store)
• Built Chrome extension with 6 files, 800+ lines of code
• Integrates VirusTotal API (70+ AV engines) for real-time URL analysis  
• Detects brand spoofing, credential harvesting, typosquatting
• Statistics dashboard tracking 7-day email threat history
• Published publicly on Chrome Web Store
Tech: JavaScript (ES6+), Chrome Extensions API (MV3), VirusTotal API v3
```

---

## שלב 6 - Tips לאישור מהיר

**הדברים שגורמים לדחייה הכי הרבה:**
1. Permissions מיותרות — יש לנו רק מה שצריך ✅
2. תיאור לא ברור של מה התוסף עושה — תהיה מפורט
3. Privacy policy חסר — לתוסף עם external API צריך privacy policy

### Privacy Policy פשוטה (צור דף GitHub Pages):
```markdown
# PhishGuard Privacy Policy

PhishGuard analyzes Gmail emails locally in your browser.

Data collected:
- Email metadata (sender, subject) — processed locally, never transmitted
- Links in emails — sent to VirusTotal API for threat analysis only
- Usage statistics — stored locally in Chrome storage only

We do not collect, store, or share any personal data on external servers.
```

---

## 🎯 סיכום Timeline

```
יום 1:  הכן screenshots + ZIP
יום 2:  שלם $5, מלא store listing, submit
יום 3-5: Review process (Google בודק)
יום 5-7: אישור + קישור חי ב-Chrome Web Store 🎉
```

---

*פרויקט זה נבנה כחלק מ-SOC Analyst portfolio של Paulo Monayer*
*GitHub: https://github.com/PauloPaulMonayer*
