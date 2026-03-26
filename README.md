# Zenthra — Vulnerability Triage Intelligence Agent v3.0

> Stop drowning in vulnerability noise. Zenthra rescores every finding by actual business risk — not just CVSS — and generates a same-day remediation brief.

---

## Quick Start

1. **Open `index.html`** in any modern browser (Chrome, Firefox, Edge, Safari)
2. **Create an account** or sign in
3. On the dashboard, click **"⚡ Load demo report"** or **"↑ Upload JSON report"** and select `assets/sample-report.json`
4. Explore all 5 dashboard tabs and chat with the AI analyst

> No server required. Runs entirely in the browser.

---

## Project Structure

```
zenthra/
├── index.html              ← Login / Sign up page
├── pages/
│   └── dashboard.html      ← Main dashboard (auth-protected)
├── css/
│   ├── themes.css          ← Cyber, Dracula, Light theme variables
│   ├── main.css            ← Global shared styles
│   ├── dashboard.css       ← Dashboard & triage UI
│   ├── auth.css            ← Login / signup page
│   └── chatbot.css         ← AI chat widget
├── js/
│   ├── auth.js             ← Cookie-based auth system
│   ├── theme.js            ← Theme switcher
│   ├── engine.js           ← Risk scoring engine
│   ├── chatbot.js          ← AI chatbot (Anthropic API)
│   └── dashboard.js        ← Full dashboard logic
└── assets/
    ├── logo.svg            ← Zenthra scan logo
    └── sample-report.json  ← Demo vulnerability report
```

---

## Features

### Authentication
- Email + password registration and login
- Passwords hashed with SHA-256 (Web Crypto API)
- Cookie-based sessions (1 day default, 7 days with "Remember me")
- Auth-protected dashboard — redirects to login if not signed in

### Themes (3)
| Theme | Description |
|-------|-------------|
| **Cyber** (default) | Dark navy/black with cyan accents — terminal aesthetic |
| **Dracula** | Purple-based dark theme — classic developer dark mode |
| **Light** | Clean white/blue — professional daytime use |

Switch themes via the icon buttons in the header (persisted to localStorage).

### Dashboard Tabs
| Tab | Content |
|-----|---------|
| **Triage** | Full ranked vuln list, filters, search, click-to-expand detail with 4 sub-tabs |
| **Risk Map** | Severity × exposure heat map, severity doughnut chart, top affected hosts |
| **AI Brief** | Auto-generated remediation plan, SLA timeline, risk score histogram |
| **Compliance** | PCI-DSS, SOC2, ISO27001, HIPAA, NIST pass/fail with failing CVEs |
| **Trends** | Severity bars, host breakdown, CVSS vs Business Risk scatter plot |

### Risk Scoring Engine
Business Risk Score (0–100) is calculated from:
- Base CVSS × 7
- +25 if KEV-listed (actively exploited)
- +12 if public PoC available
- +10/+5 if EPSS > 80% / 50%
- +8 if no authentication required
- +15 if internet-facing asset
- +12 if critical asset
- +5 if high-criticality asset

This means a CVSS 9.8 on a dev box can score lower than a CVSS 6.5 on a public payments API.

### AI Chatbot (Full-fledged Claude AI)
The chatbot is powered by **Claude Haiku** (Anthropic API) — a real AI that understands your full report context and answers any question naturally.

**To enable (2 steps):**

1. Get a free API key at **console.anthropic.com** → API Keys → Create Key
2. Open `js/config.js` in the Zenthra folder and replace `YOUR_API_KEY_HERE`:

```js
var ZENTHRA_CONFIG = {
  ANTHROPIC_API_KEY: 'sk-ant-api03-YOUR-ACTUAL-KEY-HERE',
  MODEL: 'claude-haiku-4-5',
  MAX_TOKENS: 2048
};
```

3. Save and refresh — the chatbot is now fully operational.

**What it can answer:**
- "What should I fix first?" — full contextual analysis
- "Show all KEV vulnerabilities" — shows ALL, never truncated
- "Show top 7 that can be fixed today" — respects exact numbers
- "What is your name and what do you do?" — knows it's Zenthra AI
- "Give me an IR plan" — 24-hour incident response
- Any CVE: "Explain CVE-2024-3094", "Fix steps for CVE-2021-44228"
- General security questions, attack chain analysis, compliance queries

> The config file stays on your local machine. The API key is sent only to Anthropic's API endpoint.

The chatbot has full context of the loaded vulnerability report and can:
- Answer questions about specific CVEs
- Provide immediate action steps
- Explain why business risk differs from CVSS
- Suggest remediation order
- Identify attack chain risks

Quick action chips are pre-wired for the most common queries.

---

## Supported Report Format

Upload any JSON file with a `vulnerabilities` array. The minimum required fields per vulnerability:

```json
{
  "vulnerabilities": [
    {
      "id": "CVE-2024-XXXX",
      "title": "Description",
      "cvss_score": 9.8,
      "severity": "critical",
      "affected_hosts": ["hostname"],
      "exploit_available": true,
      "kev_listed": false,
      "epss_score": 0.85,
      "attack_vector": "network",
      "auth_required": false,
      "description": "Full description"
    }
  ]
}
```

Optional fields that improve scoring:
- `asset_inventory[]` — host exposure and criticality
- `affected_packages[]` — name, installed_version, fixed_version
- `compliance_flags[]` — framework, control, failing_vulns

See `assets/sample-report.json` for a complete example.

---

## Tech Stack

| Layer | Technology |
|-------|-----------|
| Frontend | Pure HTML/CSS/JS (no framework) |
| Charts | Chart.js 4.4 |
| Auth | Web Crypto API (SHA-256) + document.cookie |
| AI | Anthropic Claude API (claude-sonnet-4) |
| Storage | localStorage (users) + cookies (session) |

---

## Hackathon Demo Script

1. Open `index.html` → show the branded login page with theme switching
2. Create a new account → notice it redirects to the dashboard
3. Load the demo report → watch the scan animation
4. On **Triage**: click CVE-2024-3094 → show the "AI Analysis" tab with immediate actions; note CVSS 9.8 → Risk 97
5. Click CVE-2021-44228 → show CVSS 10.0 but Risk 88 (internal asset, lower than payments API)
6. On **Risk Map**: show how internet-facing criticals cluster in the top-right danger zone
7. On **AI Brief**: show the auto-generated remediation plan
8. Open the AI chatbot → ask "What should I fix first?" or "Give me an IR plan"
9. Switch to **Dracula** or **Light** theme — show it applies instantly

**Pitch line:** *"Every other tool ranks Log4Shell at 10.0. Zenthra ranks it 88 — because it's on an internal pipeline. The payments API RCE scores 97 and gets a 4-hour SLA. That's the difference between CVSS and actual business risk."*
