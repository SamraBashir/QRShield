"""M3: Risk Scoring and blocklist.

Combines the findings of M1/M2 into a score (0-100) and a level: Low / Medium / High.
"""
import json
import urllib.request

from . import config, threat_intel
from .qr_decoder import classify_payload
from .url_analyzer import Finding, analyze_url, registered_domain

SUMMARIES = {
    "Low": "No major warning signs found. Still check that this is the site you expected.",
    "Medium": "Some warning signs. Only continue if you trust where this QR code came from.",
    "High": "Strong signs of a scam (quishing). Do NOT open it or enter any details.",
}


# --- Blocklist -------------------------------------------------------------

def load_blocklist() -> set[str]:
    if not config.BLOCKLIST_PATH.exists():
        return set()
    lines = config.BLOCKLIST_PATH.read_text(encoding="utf-8").splitlines()
    return {ln.strip().lower() for ln in lines if ln.strip() and not ln.startswith("#")}


def save_blocklist(domains: set[str]) -> None:
    body = "# QRShield blocklist: one domain per line\n" + "\n".join(sorted(domains)) + "\n"
    config.BLOCKLIST_PATH.write_text(body, encoding="utf-8")


def normalize_domain(text: str) -> str:
    text = text.strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    return text.split("/", 1)[0].split("@")[-1].split(":")[0].strip(".")


def is_blocked(host: str, blocklist: set[str]) -> str | None:
    for d in blocklist:
        if host == d or host.endswith("." + d):
            return d
    return None


# --- Optional threat intelligence -------------------------------------------

def safe_browsing_check(url: str) -> Finding | None:
    """Ask Google Safe Browsing (only if an API key is configured). Returns a finding or None."""
    key = config.SAFE_BROWSING_API_KEY
    if not key:
        return None
    body = {
        "client": {"clientId": "qrshield", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    req = urllib.request.Request(
        f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={key}",
        data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=4) as resp:
            data = json.load(resp)
    except Exception:
        return Finding("sb_unavailable", "Online check unavailable",
                       "Google Safe Browsing could not be reached; offline checks still applied.", 0, "info")
    if data.get("matches"):
        kinds = sorted({m.get("threatType", "") for m in data["matches"]})
        return Finding("safe_browsing", "Flagged by Google Safe Browsing",
                       "Known threat: " + ", ".join(kinds), 100, "danger")
    return Finding("safe_browsing_clean", "Not on Google Safe Browsing lists",
                   "Google has no record of this link as harmful (new scams may not be listed yet).", 0, "good")


# --- Scoring ------------------------------------------------------------------

def _non_url_findings(payload: dict) -> list[Finding]:
    t = payload["type"]
    if t == "wifi":
        sec = payload.get("security", "NOPASS")
        out = [Finding("wifi", f"Wi-Fi network: {payload.get('ssid') or '(no name)'}",
                       "Scanning will offer to join this network.", 0, "info")]
        if sec in ("NOPASS", ""):
            out.append(Finding("wifi_open", "Open Wi-Fi (no password)",
                               "Anyone nearby can watch traffic on open networks. Fake 'free Wi-Fi' is a common trap.", 35, "warn"))
        elif sec == "WEP":
            out.append(Finding("wifi_wep", "Weak WEP security", "WEP can be cracked in minutes.", 30, "warn"))
        if payload.get("hidden"):
            out.append(Finding("wifi_hidden", "Hidden network", "Hidden networks are unusual for public places.", 10, "warn"))
        return out
    if t == "sms":
        number = (payload.get("number") or "").strip()
        out = [Finding("sms", "Sends a text message", f"Pre-filled SMS to {number}: "
                       f"\"{payload.get('message', '')[:60]}\".", 20, "warn")]
        if number.isdigit() and len(number) <= 6:
            out.append(Finding("sms_short", "Short premium-rate number",
                               f"'{number}' is a short code. Texting it can charge your balance or sign you up for subscriptions.",
                               25, "danger"))
        return out
    if t == "phone":
        return [Finding("phone", "Calls a phone number", f"Number: {payload.get('number')}. "
                        "Scammers pose as banks or support lines.", 15, "warn")]
    if t == "email":
        return [Finding("email", "Opens an email", "Check the recipient before sending anything.", 5, "info")]
    if t == "contact":
        return [Finding("contact", "Contact card", "Adds a contact to your phone.", 5, "info")]
    if t == "location":
        return [Finding("location", "Map location", "Opens a place on the map.", 0, "info")]
    return [Finding("text", "Plain text", "This QR code only contains text. Opening it is harmless.", 0, "good")]


def gauge_geometry(score: int) -> dict:
    """SVG coordinates for the speedometer gauge on the result page (half circle, center 100,100, r 80)."""
    import math

    def point(frac: float, r: float = 80) -> tuple[float, float]:
        a = math.pi * frac
        return round(100 - r * math.cos(a), 2), round(100 - r * math.sin(a), 2)

    def arc(f1: float, f2: float) -> str:
        (x1, y1), (x2, y2) = point(f1), point(f2)
        return f"M {x1} {y1} A 80 80 0 0 1 {x2} {y2}"

    m, h = config.MEDIUM_THRESHOLD / 100, config.HIGH_THRESHOLD / 100
    nx, ny = point(max(0, min(score, 100)) / 100, 66)
    return {"low": arc(0, m), "medium": arc(m, h), "high": arc(h, 1), "nx": nx, "ny": ny}


def level_for(score: int) -> str:
    if score >= config.HIGH_THRESHOLD:
        return "High"
    if score >= config.MEDIUM_THRESHOLD:
        return "Medium"
    return "Low"


def assess(text: str, online: bool = True) -> dict:
    """Full pipeline for one QR payload or pasted link. Never visits the link."""
    payload = classify_payload(text)
    findings: list[Finding]
    host = reg = ""
    url = None
    intel: list[dict] = []

    if payload["type"] == "url":
        analysis = analyze_url(payload["url"], scheme_added=payload.get("scheme_added", False))
        findings = list(analysis["findings"])
        url = analysis["url"]
        host, reg = analysis["host"], analysis["registered_domain"]
        if host:
            hit = is_blocked(host, load_blocklist())
            if hit:
                findings.insert(0, Finding("blocklist", "On the QRShield blocklist",
                                           f"'{hit}' was reported as malicious by an admin.", 100, "danger"))
        if host and url.lower().startswith(("http://", "https://")):
            intel, intel_findings = threat_intel.check(url, host, reg, analysis.get("is_ip", False), online=online)
            findings += intel_findings
        if online and url.lower().startswith(("http://", "https://")):
            sb = safe_browsing_check(url)
            if sb:
                findings.append(sb)
    else:
        findings = _non_url_findings(payload)

    score = max(0, min(100, sum(f.points for f in findings)))
    level = level_for(score)
    order = {"danger": 0, "warn": 1, "info": 2, "good": 3}
    findings.sort(key=lambda f: (order.get(f.kind, 9), -f.points))

    return {
        "content": payload["content"],
        "payload_type": payload["type"],
        "url": url,
        "openable": bool(url) and url.lower().startswith(("http://", "https://")),
        "host": host,
        "registered_domain": reg or (registered_domain(host) if host else ""),
        "score": score,
        "risk_level": level,
        "summary": SUMMARIES[level],
        "findings": [f.to_dict() for f in findings],
        "details": {k: v for k, v in payload.items() if k not in ("content", "type")},
        "intel": intel,
    }
