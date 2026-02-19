# 🛡️ PhishGuard - Gmail Phishing Detector

> Chrome Extension that analyzes emails in real-time for phishing threats, spoofed senders, and malicious links.

![PhishGuard Demo](https://img.shields.io/badge/Status-Active-brightgreen) 
![Version](https://img.shields.io/badge/Version-1.0.0-blue)
![Platform](https://img.shields.io/badge/Platform-Chrome%20Extension-yellow)

---

## 🎯 What It Does

PhishGuard integrates directly into Gmail and automatically scans every email you open for:

| Check | What it detects |
|-------|----------------|
| 🎭 **Brand Spoofing** | Emails pretending to be PayPal, Amazon, Google, etc. |
| 🔗 **Link Masking** | Links where display text ≠ actual URL destination |
| 🚩 **Phishing Keywords** | Urgency tactics, credential harvesting language |
| 🔓 **Unsafe URLs** | HTTP links, URL shorteners, suspicious TLDs |
| 🔢 **Typosquatting** | paypa1.com, amaz0n.com, g00gle.com |

---

## 🔍 How It Works (Technical)

```
Gmail DOM
    │
    ▼
content.js  ──── Extracts: sender, subject, body, links
    │
    ▼ (chrome.runtime.sendMessage)
background.js
    │
    ▼
analyzer.js ──── Runs 4 detection modules:
    │              ├── analyzeSender()     → domain analysis
    │              ├── analyzeKeywords()   → NLP pattern matching  
    │              ├── analyzeLinks()      → URL inspection
    │              └── checkBrandSpoofing() → impersonation detection
    │
    ▼ Returns { score, level, findings[] }
content.js  ──── Injects warning banner into Gmail
    │
    ▼
popup.js    ──── Shows detailed report when icon clicked
```

### Risk Scoring
- **0-24**: 🟢 Safe
- **25-49**: 🟡 Suspicious  
- **50+**: 🔴 Danger (likely phishing)

---

## 🚀 Installation (Development Mode)

1. Clone this repository:
```bash
git clone https://github.com/PauloPaulMonayer/PhishGuard.git
cd PhishGuard
```

2. Open Chrome and navigate to: `chrome://extensions/`

3. Enable **Developer Mode** (toggle in top-right corner)

4. Click **"Load unpacked"** and select the `PhishGuard` folder

5. Open Gmail - PhishGuard will automatically analyze emails!

---

## 📁 Project Structure

```
PhishGuard/
├── manifest.json          # Extension configuration (Manifest V3)
├── icons/
│   ├── icon16.png
│   ├── icon48.png
│   └── icon128.png
└── src/
    ├── analyzer.js        # 🧠 Core phishing detection engine
    ├── content.js         # 💉 Gmail DOM injection & email extraction
    ├── background.js      # ⚙️  Service worker & badge management
    ├── phishguard.css     # 🎨 Injected Gmail styles
    ├── popup.html         # 🖥️  Extension popup UI
    └── popup.js           # 📊 Popup data renderer
```

---

## 🔬 Detection Engine Details

### Brand Spoofing (checkBrandSpoofing)
Checks 15+ major brands. If an email mentions "PayPal" but the sender's domain isn't `paypal.com` → flagged.

### Keyword Analysis (analyzeKeywords)  
Four categories with weighted scoring:
- **Urgency Tactics**: "urgent", "act now", "expire"
- **Credential Harvesting**: "verify account", "enter your password"  
- **Financial Scams**: "wire transfer", "prize", "bitcoin"
- **Threats**: "account will be closed", "legal action"

### Link Analysis (analyzeLinks)
- Non-HTTPS links (+10 per link)
- URL shorteners (+20 per link)
- Display/destination mismatch (+35 per link) ← *most dangerous*
- Suspicious TLDs (.xyz, .top, .click, etc.) (+25 per link)

### Sender Analysis (analyzeSender)
- Suspicious TLD in sender domain (+30)
- Domain with numbers/typosquatting (+15)
- Multiple hyphens pattern (+15)
- Unusually long domain (+20)

---

## 🛣️ Roadmap

- [ ] **v1.1**: VirusTotal API integration for link scanning
- [ ] **v1.2**: Machine Learning model for improved detection
- [ ] **v1.3**: Report phishing emails to Google with one click
- [ ] **v1.4**: Statistics dashboard (emails scanned, threats blocked)
- [ ] **v2.0**: Support for Outlook Web App

---

## 🔒 Privacy

- **No data is sent to external servers** (v1.0)
- All analysis runs **locally in your browser**
- Email content never leaves your machine
- Storage only used for popup display (cleared per session)

---

## 👨‍💻 Author

**Paulo Monayer** - NOC Engineer → SOC Analyst  
- 🐙 GitHub: [@PauloPaulMonayer](https://github.com/PauloPaulMonayer)
- 💼 LinkedIn: [paulo-monayer](https://www.linkedin.com/in/paulo-monayer/)
- 🌐 Portfolio: [paulomonayer.com](https://paulomonayer.com)

---

## ⚠️ Disclaimer

PhishGuard is a security awareness tool. It significantly reduces phishing risk but is **not 100% foolproof**. Always use critical thinking before clicking links or sharing credentials.

---

*Built as part of a cybersecurity portfolio - demonstrating real-world SOC analyst skills: threat detection, indicator analysis, and security tooling.*
