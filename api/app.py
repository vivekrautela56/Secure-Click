# api/app.py
from dotenv import load_dotenv
import os
import time
import json
from urllib.parse import urlparse

# Ensure .env loaded relative to this file
basedir = os.path.dirname(__file__)
load_dotenv(dotenv_path=os.path.join(basedir, ".env"))

from flask import Flask, request, jsonify
from flask_cors import CORS

# Import utilities and DB functions
# Adjust these imports if your project layout differs
from utils import (
    reputation_gate,
    heuristic_check,
    extract_features,
    whitelist_check,
    blacklist_check,
)
from database import init_db, save_scan, get_recent_scans

# ML model helper
try:
    from model import predict_phishing
except Exception:
    # best-effort fallback if model module is missing
    def predict_phishing(_features):
        return {"error": "model_not_available"}

app = Flask(__name__)
CORS(app)

# initialize DB
init_db()

# Debug route for checking env keys
@app.route("/envcheck", methods=["GET"])
def envcheck():
    """Simple debug endpoint: returns boolean flags for presence of keys."""
    return {
        "VT_API_KEY": bool(os.getenv("VT_API_KEY")),
        "GSB_API_KEY": bool(os.getenv("GSB_API_KEY")),
    }


# Thresholds per PRD
SAFE_THRESHOLD = 0.5   # < 0.5 => Safe
PHISHING_CONF = 1.0    # == 1.0 => Phishing


@app.route("/predict", methods=["POST"])
def predict():
    """
    Predict endpoint that:
      - uses external reputation (GSB / VT) if available
      - checks whitelist/blacklist
      - falls back to ML model (predict_phishing returning {'probability': float})
      - uses heuristics as additional fallback
      - returns JSON: { url, status, confidence, reason, ts }
    """
    payload = request.get_json(force=True, silent=True) or {}
    url = (payload.get("url") or "").strip()
    if not url:
        return jsonify({"error": "missing url"}), 400

    # Normalize URL (ensure scheme)
    try:
        parsed = urlparse(url)
        if not parsed.scheme:
            url = "http://" + url
    except Exception:
        pass

    ts = int(time.time() * 1000)

    # Quick whitelist/blacklist checks
    try:
        if whitelist_check(url):
            rec = {"url": url, "status": "Safe", "confidence": 0.0, "reason": "whitelist", "ts": ts}
            try:
                save_scan(rec["url"], rec["status"], rec["confidence"], rec["ts"], rec["reason"])
            except TypeError:
                try:
                    save_scan(rec["url"], rec["status"], rec["confidence"], rec["ts"], json.dumps({}), rec["reason"])
                except Exception:
                    app.logger.debug("save_scan fallback failed for whitelist")
            return jsonify(rec)

        if blacklist_check(url):
            rec = {"url": url, "status": "Phishing", "confidence": 1.0, "reason": "blacklist", "ts": ts}
            try:
                save_scan(rec["url"], rec["status"], rec["confidence"], rec["ts"], rec["reason"])
            except TypeError:
                try:
                    save_scan(rec["url"], rec["status"], rec["confidence"], rec["ts"], json.dumps({}), rec["reason"])
                except Exception:
                    app.logger.debug("save_scan fallback failed for blacklist")
            return jsonify(rec)
    except Exception as e:
        app.logger.warning("whitelist/blacklist check failed: %s", e)

    # 1) External reputation (Google Safe Browsing / VirusTotal)
    try:
        ext = reputation_gate(url)
        app.logger.debug("reputation_gate result for %s => %s", url, ext)
        if ext:
            status = ext.get("status", "Suspicious")
            confidence = float(ext.get("confidence", 0.0))
            reason = ext.get("reason", "external")
            rec = {"url": url, "status": status, "confidence": confidence, "reason": reason, "ts": ts}

            # Save features + result (best-effort)
            try:
                features = extract_features(url)
            except Exception:
                features = {}
            try:
                # Try signature: save_scan(url, status, confidence, ts, features_json, reason)
                save_scan(url, status, confidence, ts, json.dumps(features), reason)
            except TypeError:
                # Fallback signature: save_scan(url, status, confidence, ts, reason)
                try:
                    save_scan(url, status, confidence, ts, reason)
                except Exception:
                    app.logger.warning("save_scan failed saving external verdict")
            except Exception as e:
                app.logger.warning("save_scan error: %s", e)

            return jsonify(rec)
    except Exception as e:
        app.logger.warning("reputation_gate error: %s", e)
        # continue to ML/heuristics

    # 2) ML prediction (model)
    confidence = 0.0
    reason = "ml"
    try:
        try:
            features = extract_features(url)
        except Exception:
            features = {}
        ml_out = predict_phishing(features)
        if ml_out.get("error"):
            app.logger.debug("predict_phishing returned error: %s", ml_out.get("error"))
            confidence = 0.0
            reason = "ml_error"
        else:
            confidence = float(ml_out.get("probability", 0.0))
            reason = "ml"
    except Exception as e:
        app.logger.warning("ML prediction error: %s", e)
        confidence = 0.0
        reason = "ml_exception"

    # 3) Heuristics fallback if ML produced no strong signal
    if confidence == 0.0 or confidence is None:
        try:
            h = heuristic_check(url)
            if isinstance(h, (int, float)):
                confidence = float(h)
                reason = "heuristics"
            elif isinstance(h, dict):
                confidence = float(h.get("confidence", 0.0))
                reason = h.get("reason", "heuristics")
        except Exception as e:
            app.logger.warning("heuristic_check failed: %s", e)
            confidence = float(confidence or 0.0)
            reason = reason or "heuristic_error"

    # Apply thresholds to derive status
    if confidence >= PHISHING_CONF:
        status = "Phishing"
    elif confidence >= SAFE_THRESHOLD:
        status = "Suspicious"
    else:
        status = "Safe"

    rec = {"url": url, "status": status, "confidence": round(float(confidence), 4), "reason": reason, "ts": ts}

    # Persist scan (best-effort)
    try:
        try:
            features = extract_features(url)
        except Exception:
            features = {}
        try:
            save_scan(url, status, rec["confidence"], ts, json.dumps(features), reason)
        except TypeError:
            try:
                save_scan(url, status, rec["confidence"], ts, reason)
            except Exception:
                app.logger.debug("save_scan fallback failed")
    except Exception:
        app.logger.exception("Error while saving scan")

    return jsonify(rec)


@app.route("/history", methods=["GET"])
def history():
    """Endpoint to get scan history. Returns list of scans (most recent first)."""
    try:
        scans = get_recent_scans()
    except Exception as e:
        app.logger.warning("get_recent_scans failed: %s", e)
        scans = []
    return jsonify(scans)


if __name__ == "__main__":
    # Run the dev server (change in production)
    app.run(debug=True, host="0.0.0.0", port=int(os.getenv("PORT", "5000")))
