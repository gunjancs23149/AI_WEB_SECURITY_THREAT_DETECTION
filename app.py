"""  """"""
app.py
------
Flask backend for CyberShield AI — URL & Web Threat Detection System.

Analyzes URLs for:
  - ML-detected threats: SQLi, XSS, Phishing, CSRF, DDoS, Loophole
  - Rule-based loophole detection: open redirect, path traversal, IDOR,
    exposed endpoints, command injection, SSRF, auth bypass, etc.
  - Improvement suggestions for clean URLs
"""

import json
import logging
import os
import pickle
from datetime import datetime
from pathlib import Path

from flask import Flask, render_template, request, jsonify, send_from_directory
from flask_sqlalchemy import SQLAlchemy
import numpy as np
from tensorflow.keras.models import load_model
from tensorflow.keras.preprocessing.sequence import pad_sequences

from url_analyzer import analyze_url

# ── Logging ──
logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
)
logger = logging.getLogger("threat_detector")

DEBUG_PREDICTIONS = True

BASE_DIR = Path(__file__).resolve().parent
MODEL_DIR = BASE_DIR / "model"
DB_PATH   = BASE_DIR / "threats.db"

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = f"sqlite:///{DB_PATH}"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)


# ── Database Models ──

class ThreatLog(db.Model):
    """Logs for the Web Request Analyzer (raw HTTP string input)."""
    id          = db.Column(db.Integer, primary_key=True)
    timestamp   = db.Column(db.DateTime, default=datetime.utcnow)
    input_text  = db.Column(db.String(1000), nullable=False)
    label       = db.Column(db.String(50), nullable=False)
    confidence  = db.Column(db.Float, nullable=False)
    is_malicious = db.Column(db.Boolean, nullable=False)

    def to_dict(self):
        return {
            "id":           self.id,
            "timestamp":    self.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "input_text":   self.input_text,
            "label":        self.label,
            "confidence":   self.confidence,
            "is_malicious": self.is_malicious,
        }


class UrlScanLog(db.Model):
    """Logs for the URL Security Analyzer (ML + rule-based loophole detection)."""
    id                 = db.Column(db.Integer, primary_key=True)
    timestamp          = db.Column(db.DateTime, default=datetime.utcnow)
    url                = db.Column(db.String(2000), nullable=False)
    label              = db.Column(db.String(50), nullable=False)
    confidence         = db.Column(db.Float, nullable=False)
    is_malicious       = db.Column(db.Boolean, nullable=False)
    loopholes_detected = db.Column(db.Boolean, default=False)
    loophole_count     = db.Column(db.Integer, default=0)
    loopholes_json     = db.Column(db.Text, nullable=False, default="[]")
    suggestions_json   = db.Column(db.Text, nullable=False, default="[]")
    description        = db.Column(db.Text, nullable=False, default="")

    def to_dict(self):
        try:
            loopholes = json.loads(self.loopholes_json)
        except Exception:
            loopholes = []
        try:
            suggestions = json.loads(self.suggestions_json)
        except Exception:
            suggestions = []
        return {
            "id":                 self.id,
            "timestamp":          self.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
            "url":                self.url,
            "label":              self.label,
            "confidence":         self.confidence,
            "is_malicious":       self.is_malicious,
            "loopholes_detected": self.loopholes_detected,
            "loophole_count":     self.loophole_count,
            "loopholes":          loopholes,
            "suggestions":        suggestions,
            "description":        self.description,
        }


with app.app_context():
    db.create_all()


# ── Load model + preprocessing artifacts ──
model = load_model(MODEL_DIR / "threat_model.keras")

with open(MODEL_DIR / "tokenizer.pickle", "rb") as f:
    tokenizer = pickle.load(f)

with open(MODEL_DIR / "label_encoder.pickle", "rb") as f:
    label_encoder = pickle.load(f)

with open(MODEL_DIR / "config.json") as f:
    config = json.load(f)

MAX_LEN = config["max_len"]

THREAT_INFO = {
    "Normal":   "No malicious pattern detected. Request looks safe.",
    "SQLi":     "SQL Injection pattern detected — attacker may be trying to manipulate the database.",
    "XSS":      "Cross-Site Scripting pattern detected — attacker may be injecting malicious scripts.",
    "Phishing": "Phishing indicators detected — this looks like a fake/deceptive login or verification link.",
    "CSRF":     "Cross-Site Request Forgery pattern detected — a forged request acting on behalf of a user.",
    "DDoS":     "Traffic pattern consistent with a Denial-of-Service / flood attack.",
    "Loophole": "Website vulnerability detected — open redirect, path traversal, IDOR, or exposed endpoint found.",
}


def predict(text: str):
    """
    Run the LSTM+GRU classifier on ``text`` and return a threat assessment.

    Thresholding logic:
      - If highest-scoring class is a threat AND confidence >= THREAT_CONFIDENCE_THRESHOLD → accept it.
      - If highest-scoring class is 'Normal' → accept it.
      - If threat class but confidence too low → default to Normal (avoid false positives).
    """
    THREAT_CONFIDENCE_THRESHOLD = 0.40

    seq    = tokenizer.texts_to_sequences([text])
    padded = pad_sequences(seq, maxlen=MAX_LEN, padding="post", truncating="post")

    if DEBUG_PREDICTIONS:
        raw_seq   = seq[0] if seq and seq[0] else []
        nonzero   = int(np.count_nonzero(padded[0]))
        logger.debug(
            "[TOKENIZE] input_len=%d | seq_len=%d | unique_tokens=%d | first_20=%s",
            len(text), len(raw_seq), len(set(raw_seq)), raw_seq[:20],
        )
        logger.debug(
            "[PAD] shape=%s | non_zero=%d / %d",
            padded.shape, nonzero, MAX_LEN,
        )

    probs   = model.predict(padded, verbose=0)[0]
    classes = label_encoder.classes_
    ranked  = sorted(zip(classes, probs), key=lambda x: x[1], reverse=True)

    if DEBUG_PREDICTIONS:
        scores_str = " | ".join(f"{c}={float(p)*100:.2f}%" for c, p in ranked)
        logger.debug("[SOFTMAX] %s", scores_str)

    top_label, top_conf = ranked[0]
    decision_reason = ""

    if top_label == "Normal":
        decision_reason = "Model top prediction is Normal — accepted as safe."
    elif float(top_conf) >= THREAT_CONFIDENCE_THRESHOLD:
        decision_reason = (
            f"Threat class '{top_label}' confidence {float(top_conf)*100:.1f}% "
            f">= threshold {THREAT_CONFIDENCE_THRESHOLD*100:.0f}% — accepted."
        )
    else:
        decision_reason = (
            f"Threat class '{top_label}' confidence {float(top_conf)*100:.1f}% "
            f"< threshold {THREAT_CONFIDENCE_THRESHOLD*100:.0f}% — "
            f"defaulting to Normal (insufficient confidence)."
        )
        top_label = "Normal"
        for lbl, prob in ranked:
            if lbl == "Normal":
                top_conf = prob
                break

    if DEBUG_PREDICTIONS:
        logger.debug(
            "[DECISION] label=%s | confidence=%.2f%% | is_malicious=%s | reason=%s",
            top_label, float(top_conf) * 100, top_label != "Normal", decision_reason,
        )

    result = {
        "label":           top_label,
        "confidence":      round(float(top_conf) * 100, 2),
        "is_malicious":    top_label != "Normal",
        "description":     THREAT_INFO.get(top_label, ""),
        "all_scores":      [{"label": c, "score": round(float(p) * 100, 2)} for c, p in ranked],
        "decision_reason": decision_reason,
    }

    # Log to ThreatLog (web request analyzer history)
    log_entry = ThreatLog(
        input_text=text[:1000],
        label=result["label"],
        confidence=result["confidence"],
        is_malicious=result["is_malicious"],
    )
    db.session.add(log_entry)
    db.session.commit()

    return result


# ── Page Routes ──

@app.route("/")
def home():
    return render_template("home.html")

@app.route("/dashboard")
def dashboard():
    return render_template("dashboard.html")

@app.route("/analyzer")
def analyzer():
    return render_template("analyzer.html")

@app.route("/url-scanner")
def url_scanner():
    return render_template("url_scanner.html")

@app.route("/logs")
def logs():
    return render_template("logs.html")


# ── API: Web Request Analyzer (raw HTTP strings) ──

@app.route("/predict", methods=["POST"])
def predict_route():
    data = request.get_json(force=True)
    text = (data.get("input") or "").strip()
    if not text:
        return jsonify({"error": "Please enter a URL or request string."}), 400
    result = predict(text)
    return jsonify(result)

@app.route("/api/logs", methods=["GET"])
def get_logs():
    limit   = request.args.get("limit", 100, type=int)
    entries = ThreatLog.query.order_by(ThreatLog.timestamp.desc()).limit(limit).all()
    return jsonify([e.to_dict() for e in entries])

@app.route("/api/stats", methods=["GET"])
def get_stats():
    total     = ThreatLog.query.count()
    malicious = ThreatLog.query.filter_by(is_malicious=True).count()
    safe      = total - malicious
    labels    = ["SQLi", "XSS", "Phishing", "CSRF", "DDoS", "Loophole", "Normal"]
    breakdown = {lbl: ThreatLog.query.filter_by(label=lbl).count() for lbl in labels}
    return jsonify({"total": total, "malicious": malicious, "safe": safe, "breakdown": breakdown})


# ── API: URL Security Analyzer ──

@app.route("/api/url/analyze", methods=["POST"])
def analyze_url_route():
    data = request.get_json(force=True)
    url  = (data.get("url") or "").strip()
    if not url:
        return jsonify({"error": "Please enter a URL to analyze."}), 400

    result = analyze_url(url, predict)

    if "error" in result and "label" not in result:
        return jsonify(result), 400

    # Log to UrlScanLog
    try:
        log_entry = UrlScanLog(
            url                = result.get("url", url)[:2000],
            label              = result.get("label", "Normal"),
            confidence         = result.get("confidence", 0.0),
            is_malicious       = result.get("is_malicious", False),
            loopholes_detected = result.get("loopholes_detected", False),
            loophole_count     = result.get("loophole_count", 0),
            loopholes_json     = json.dumps(result.get("loopholes", [])),
            suggestions_json   = json.dumps(result.get("suggestions", [])),
            description        = result.get("description", "")[:2000],
        )
        db.session.add(log_entry)
        db.session.commit()
        result["id"] = log_entry.id
    except Exception as e:
        db.session.rollback()
        result["id"] = None
        app.logger.error(f"Error logging URL scan: {e}")

    return jsonify(result)


@app.route("/api/url/logs", methods=["GET"])
def get_url_logs():
    limit   = request.args.get("limit", 100, type=int)
    entries = UrlScanLog.query.order_by(UrlScanLog.timestamp.desc()).limit(limit).all()
    return jsonify([e.to_dict() for e in entries])


@app.route("/api/url/stats", methods=["GET"])
def get_url_stats():
    total     = UrlScanLog.query.count()
    malicious = UrlScanLog.query.filter_by(is_malicious=True).count()
    safe      = total - malicious
    loopholes = UrlScanLog.query.filter_by(loopholes_detected=True).count()
    labels    = ["SQLi", "XSS", "Phishing", "CSRF", "DDoS", "Loophole", "Normal"]
    breakdown = {lbl: UrlScanLog.query.filter_by(label=lbl).count() for lbl in labels}
    return jsonify({
        "total":     total,
        "malicious": malicious,
        "safe":      safe,
        "loopholes": loopholes,
        "breakdown": breakdown,
    })


@app.route("/api/url/logs/<int:log_id>", methods=["DELETE"])
def delete_url_log(log_id):
    entry = UrlScanLog.query.get_or_404(log_id)
    db.session.delete(entry)
    db.session.commit()
    return jsonify({"success": True, "message": "Log entry deleted."})


@app.route("/ieee")
def ieee_dashboard():
    return send_from_directory(Path(__file__).parent / "IEEE", "index.html")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug = "PORT" not in os.environ
    app.run(host="0.0.0.0", port=port, debug=debug, use_reloader=False)
