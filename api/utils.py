# api/utils.py
import re
from urllib.parse import urlparse
import os
import time
import json
import base64
import requests

# Load keys from environment
VT_API_KEY = os.getenv("VT_API_KEY", "").strip()
GSB_API_KEY = os.getenv("GSB_API_KEY", "").strip()

# Simple in-memory cache to reduce external calls: {(provider, url): (expiry, data)}
_CACHE = {}

DEFAULT_TIMEOUT = 3  # seconds


def _get_cache(provider, url):
    key = (provider, url)
    entry = _CACHE.get(key)
    if not entry:
        return None
    expires_at, data = entry
    if time.time() > expires_at:
        _CACHE.pop(key, None)
        return None
    return data


def _set_cache(provider, url, data, ttl=3600):
    _CACHE[(provider, url)] = (time.time() + ttl, data)


# -------------------- VirusTotal v3 --------------------
def vt_lookup(url: str):
    """
    Query VirusTotal v3 for a URL report.
    Returns dict with:
      { ok: bool, known: bool, malicious: int, suspicious: int, harmless: int, undetected: int, raw: {...} }
    """
    if not VT_API_KEY:
        return {"ok": False, "reason": "no_api_key"}

    cached = _get_cache("vt", url)
    if cached is not None:
        return cached

    try:
        # VirusTotal expects a URL id: base64(url) without padding
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        headers = {"x-apikey": VT_API_KEY}
        resp = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}",
                            headers=headers, timeout=DEFAULT_TIMEOUT)
        if resp.status_code == 404:
            # Unknown to VT (not analyzed)
            out = {"ok": True, "known": False}
            _set_cache("vt", url, out, ttl=900)
            return out

        resp.raise_for_status()
        data = resp.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        undetected = int(stats.get("undetected", 0))
        out = {
            "ok": True,
            "known": True,
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "raw": data
        }
        # If malicious then cache longer; otherwise shorter TTL
        ttl = 24 * 3600 if malicious > 0 else 3600
        _set_cache("vt", url, out, ttl=ttl)
        return out
    except Exception as e:
        out = {"ok": False, "error": str(e)}
        _set_cache("vt", url, out, ttl=300)
        return out


# -------------------- Google Safe Browsing v5 --------------------
def gsb_lookup(url: str):
    """
    Query Google Safe Browsing v5 threatMatches:find.
    Returns dict: { ok: bool, match: bool, matches: [...] }
    """
    if not GSB_API_KEY:
        return {"ok": False, "reason": "no_api_key"}

    cached = _get_cache("gsb", url)
    if cached is not None:
        return cached

    body = {
        "client": {"clientId": "secureclick", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }
    try:
        resp = requests.post(
            f"https://safebrowsing.googleapis.com/v5/threatMatches:find?key={GSB_API_KEY}",
            headers={"Content-Type": "application/json"},
            data=json.dumps(body),
            timeout=DEFAULT_TIMEOUT
        )
        resp.raise_for_status()
        data = resp.json()
        matches = data.get("matches", [])
        out = {"ok": True, "match": bool(matches), "matches": matches}
        ttl = 24 * 3600 if matches else 3600
        _set_cache("gsb", url, out, ttl=ttl)
        return out
    except Exception as e:
        out = {"ok": False, "error": str(e)}
        _set_cache("gsb", url, out, ttl=300)
        return out


# -------------------- Reputation Gate --------------------
def reputation_gate(url: str):
    """
    Use GSB and VT to produce a hard verdict if possible.
    Returns:
      None -> no definitive external verdict (caller should continue local heuristics/ML)
      dict -> { status: "Phishing"|"Suspicious"|"Safe", confidence: float, reason: str }
    """
    # 1) Google Safe Browsing is authoritative: if match -> Phishing
    gsb = gsb_lookup(url)
    if gsb.get("ok") and gsb.get("match"):
        return {"status": "Phishing", "confidence": 1.0, "reason": "google_safe_browsing"}

    # 2) VirusTotal: if malicious votes -> Phishing; if suspicious votes -> Suspicious
    vt = vt_lookup(url)
    if vt.get("ok") and vt.get("known"):
        if vt.get("malicious", 0) > 0:
            return {"status": "Phishing", "confidence": 1.0, "reason": "virustotal_malicious"}
        if vt.get("suspicious", 0) > 0:
            # choose a confidence for suspicious (tunable)
            return {"status": "Suspicious", "confidence": 0.85, "reason": "virustotal_suspicious"}

    # no definitive external verdict
    return None


# -------------------- Local heuristics and helpers --------------------
# Blacklist and Whitelist (simple lists, can be expanded or loaded from file/API)
BLACKLIST = [
    "phishingsite.com",
    "maliciousdomain.net",
    # Add more known phishing domains
]

WHITELIST = [
    "google.com",
    "github.com",
    "stackoverflow.com",
    # Add trusted domains
]


def extract_features(url):
    """
    Extract features from URL for classification.
    """
    features = {}
    parsed = urlparse(url)

    # Basic features
    features['url_length'] = len(url)
    features['domain_length'] = len(parsed.netloc)
    features['path_length'] = len(parsed.path)
    features['query_length'] = len(parsed.query)

    # Counts
    features['num_dots'] = url.count('.')
    features['num_hyphens'] = url.count('-')
    features['num_at'] = url.count('@')
    features['num_slashes'] = url.count('/')
    features['num_question_marks'] = url.count('?')
    features['num_equals'] = url.count('=')
    features['num_percent'] = url.count('%')
    features['num_ampersand'] = url.count('&')

    # HTTPS
    features['has_https'] = 1 if parsed.scheme == 'https' else 0

    # IP address
    features['is_ip'] = 1 if re.match(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', parsed.netloc) else 0

    # Subdomains
    subdomains = parsed.netloc.split('.')
    features['num_subdomains'] = len(subdomains) - 2 if len(subdomains) > 2 else 0

    # Suspicious keywords
    suspicious_words = ['login', 'bank', 'secure', 'account', 'update', 'free', 'win', 'password']
    features['has_suspicious_words'] = 1 if any(word in url.lower() for word in suspicious_words) else 0

    # Encoding
    features['has_encoding'] = 1 if '%' in url else 0

    return features


def heuristic_check(url):
    """
    Rule-based heuristics for phishing detection (tuned for stricter detection).
    Returns a score between 0 and 1.
    """
    score = 0.0
    parsed = urlparse(url)
    host = (parsed.netloc or "").lower()
    path = parsed.path or ""
    scheme = parsed.scheme or ""

    # 1) IP-based URL — much higher weight
    if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', host) or re.match(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', host):
        score += 0.55  # strong indicator

    # 2) Excessive hyphens or presence of '@'
    if url.count('-') > 3:
        score += 0.15
    if url.count('@') > 0:
        score += 0.35

    # 3) No HTTPS — larger penalty for non-https
    if scheme != 'https':
        score += 0.15

    # 4) Very short or odd-looking hostnames (common in phishing)
    if host and (len(host) < 8 or host.count('.') > 3):
        score += 0.10

    # 5) Suspicious TLDs (keep)
    suspicious_tlds = ['.tk', '.ml', '.ga', '.cf']
    if any(host.endswith(tld) for tld in suspicious_tlds):
        score += 0.20

    # 6) Misspelled domains detection (improved)
    # simple heuristics: repeated letter/zero substitution or common brand typos
    # increase weight if suspicious brand-like substrings present
    suspicious_brand_patterns = [r'g[o0]{2}gle', r'paypa[i1]']  # add more patterns as needed
    for pat in suspicious_brand_patterns:
        if re.search(pat, url.lower()):
            score += 0.45

    # 7) Path length + encoding (obfuscation)
    if len(path) > 80:
        score += 0.10
    if '%' in url:
        score += 0.05

    # 8) Cap the score
    return min(score, 1.0)



def blacklist_check(url):
    """
    Check if URL domain is in blacklist.
    """
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    return domain in BLACKLIST


def whitelist_check(url):
    """
    Check if URL domain is in whitelist.
    """
    parsed = urlparse(url)
    domain = parsed.netloc.lower()
    return domain in WHITELIST


def get_domain_age(domain):
    """
    Placeholder for domain age check (requires WHOIS API).
    Returns dummy value.
    """
    # In real implementation, use WHOIS API
    return 365  # days


def check_external_api(url):
    """
    Optional: Check with external API like Google Safe Browsing.
    Placeholder.
    """
    # Example: Integrate with PhishTank or Google Safe Browsing
    # For now, return None
    return None
