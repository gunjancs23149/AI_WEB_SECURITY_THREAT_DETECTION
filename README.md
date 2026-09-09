# CyberShield AI — Web Threat & URL Security Analyzer

A full-stack web security intelligence platform that combines a custom-trained deep learning model with a rule-based vulnerability engine to analyze URLs for threats and exploitable weaknesses in real time.

---

## What It Does

Most security tools either scan for known malware signatures or run automated penetration tests that require significant setup. CyberShield AI takes a different approach — you paste a URL and it gives you an immediate, layered verdict covering:

- **ML-based threat classification** — the model tells you whether the URL pattern resembles SQLi, XSS, Phishing, CSRF, DDoS, or a general loophole attempt.
- **Rule-based loophole detection** — 25+ handcrafted regex checks that catch attack surfaces a neural network can miss: open redirects, path traversal, IDOR, exposed configuration files, command injection, SSRF, JWT leaks, auth bypass tokens, and more.
- **Security improvement suggestions** — for URLs that come back clean, the analyzer still audits the structure and returns actionable hardening advice (e.g., upgrade to HTTPS, remove sensitive parameters from query strings, rename predictable admin routes).

The idea is to give developers and security researchers a fast, explainable first pass on any URL without having to spin up a full scanner.

---

## Architecture

```
+--------------------------------------------+
|                  Browser                   |
|        (HTML + Vanilla JS frontend)        |
+-------------------+------------------------+
                    |  HTTP / JSON
+-------------------v------------------------+
|            Flask Application               |
|                 app.py                     |
|                                            |
|  +--------------+   +------------------+  |
|  |   ML Engine  |   | Rule-based Engine|  |
|  | Bi-LSTM+GRU  |   | url_analyzer.py  |  |
|  | (TensorFlow) |   | 25+ loophole     |  |
|  +--------------+   +------------------+  |
|                                            |
|  +---------------------------------------+ |
|  |          SQLite (threats.db)          | |
|  |   ThreatLog  |  UrlScanLog tables     | |
|  +---------------------------------------+ |
+--------------------------------------------+
```

**Model:** Bidirectional LSTM + GRU classifier trained on 10,500 labeled URL samples (1,500 per class across 7 categories). Outputs per-class probability scores with a configurable confidence threshold to minimize false positives.

---

## Threat Classes

| Class | Description |
|---|---|
| `Normal` | No known threat pattern — URL appears safe |
| `SQLi` | SQL Injection — attempts to manipulate a backend database through the URL |
| `XSS` | Cross-Site Scripting — malicious script injection via URL parameters |
| `Phishing` | Deceptive URLs crafted to mimic legitimate login or verification pages |
| `CSRF` | Cross-Site Request Forgery — forged requests that exploit user sessions |
| `DDoS` | Traffic patterns consistent with flood / denial-of-service attempts |
| `Loophole` | Structural vulnerabilities — open redirect, path traversal, exposed endpoints, etc. |

---

## Loophole Detection Coverage

The rule engine checks for the following vulnerability categories regardless of what the ML model returns:

- **Open Redirect** — redirect/next/return parameters pointing to external domains
- **Path Traversal** — `../`, URL-encoded variants, and references to `/etc/passwd`, `win.ini`, etc.
- **Exposed Configuration Files** — `.env`, `.git/`, `.htpasswd`, `.htaccess`, `web.config`
- **Exposed Admin / Debug Endpoints** — `/admin`, `/phpmyadmin`, `/swagger`, `/actuator/health`, etc.
- **IDOR Patterns** — numeric IDs in parameters like `user_id`, `account`, `order_id`
- **Sensitive Data in Query Strings** — tokens, passwords, API keys, SSNs in plaintext
- **Auth Bypass Tokens** — `?debug=1`, `?admin=true`, `?bypass=`, `?test=1`
- **Command Injection** — shell metacharacters in parameter values
- **SSRF Indicators** — internal IPs (192.168.x, 10.x, 127.x) or `localhost` in URL parameters
- **JWT / Bearer Token Exposure** — full tokens embedded in query parameters
- **XXE / SSTI Vectors** — XML entity references and template injection syntax in URLs
- **Unencrypted Credentials** — `username=` or `password=` in plaintext query strings

---

## Project Structure

```
finalproject/
|
+-- app.py               # Flask server — routes, ML inference, DB logging
+-- url_analyzer.py      # URL parser, loophole detection engine, suggestion generator
+-- requirements.txt     # Python dependencies
+-- threats.db           # SQLite database (auto-created on first run)
|
+-- model/
|   +-- threat_model.keras       # Trained Bi-LSTM+GRU model
|   +-- tokenizer.pickle         # Fitted Keras tokenizer
|   +-- label_encoder.pickle     # Sklearn LabelEncoder
|   +-- config.json              # max_len and training metadata
|
+-- model_backup/        # Previous model snapshot
|
+-- static/
|   +-- style.css        # Application stylesheet
|
+-- templates/
    +-- base.html         # Shared layout with sidebar navigation
    +-- home.html         # Landing page
    +-- analyzer.html     # Raw HTTP request analyzer
    +-- url_scanner.html  # URL security analyzer (main feature)
    +-- dashboard.html    # Threat statistics and charts
    +-- logs.html         # Full scan history
```

---

## Getting Started

### Prerequisites

- Python 3.9 or higher
- pip

### Installation

```bash
# Clone the repository
git clone https://github.com/your-username/cybershield-ai.git
cd cybershield-ai

# Create and activate a virtual environment
python -m venv venv

# Windows
venv\Scripts\activate

# macOS / Linux
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### Running the Application

```bash
python app.py
```

The server starts on `http://127.0.0.1:5000`. Navigate to `/url-scanner` to start analyzing URLs.

> **Note:** TensorFlow takes a few seconds to load the model on first startup — this is normal.

---

## API Reference

All endpoints return JSON.

### `POST /api/url/analyze`

Analyze a URL for threats and vulnerabilities.

**Request body:**
```json
{ "url": "https://example.com/view?file=../../etc/passwd" }
```

**Response:**
```json
{
  "url": "https://example.com/view?file=../../etc/passwd",
  "label": "Phishing",
  "confidence": 90.7,
  "is_malicious": true,
  "loopholes_detected": true,
  "loophole_count": 3,
  "loopholes": [
    {
      "title": "Path Traversal",
      "severity": "Critical",
      "description": "Directory traversal sequences detected...",
      "category": "Path Traversal"
    }
  ],
  "suggestions": [],
  "all_scores": [
    { "label": "Phishing", "score": 90.7 },
    { "label": "Normal", "score": 4.2 }
  ]
}
```

### `GET /api/url/logs?limit=100`

Returns the last N URL scan results from the database.

### `GET /api/url/stats`

Returns aggregate statistics — total scans, malicious count, loophole count, per-class breakdown.

### `DELETE /api/url/logs/<id>`

Deletes a specific scan log entry by ID.

---

## Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python 3, Flask, Flask-SQLAlchemy |
| ML Framework | TensorFlow / Keras |
| Model Architecture | Bidirectional LSTM + GRU |
| Database | SQLite |
| Frontend | HTML5, Vanilla CSS, Vanilla JS |
| URL Parsing | Python `urllib.parse` |
| Rule Engine | Custom regex-based pattern matching |

---

## Limitations

- The model was trained on URL string patterns — it does not actively crawl or interact with the target website.
- Confidence thresholds are tuned to reduce false positives; a URL can carry threat indicators without crossing the decision boundary.
- Rule-based checks work on URL structure only — server-side misconfigurations that don't manifest in the URL won't be caught.
- The loophole detector flags *potential* attack surfaces, not confirmed vulnerabilities. Always validate findings in a controlled environment.

---

## License

MIT License. See `LICENSE` for details.
