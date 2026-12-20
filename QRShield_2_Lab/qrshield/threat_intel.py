"""M3 (Mussab): Threat Intelligence panel, using free tools that need no API key.

Tools:
  1. OpenPhish community feed       - live phishing links (downloaded to data/feeds/)
  2. Phishing.Database (GitHub)     - ~400,000 active phishing domains (downloaded to data/feeds/)
  3. RDAP domain age (rdap.org)     - when the domain was registered
  4. DNS lookup (Python socket)     - which IP the domain points to, or if it doesn't exist

The feeds are checked offline. RDAP and DNS only send the DOMAIN NAME, never the full link,
and QRShield still never opens the website itself.
"""
import ipaddress
import json
import socket
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from datetime import datetime, timezone

from . import config
from .url_analyzer import FREE_HOSTING, SHORTENERS, Finding, official_brand

FEEDS_DIR = config.DATA_DIR / "feeds"
FEEDS_DIR.mkdir(exist_ok=True)

FEEDS = {
    "openphish": {
        "name": "OpenPhish",
        "url": "https://openphish.com/feed.txt",
        "file": FEEDS_DIR / "openphish.txt",
        "kind": "url",
    },
    "phishdb": {
        "name": "Phishing.Database",
        "url": "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt",
        "file": FEEDS_DIR / "phishing_database_domains.txt",
        "kind": "domain",
    },
}

USER_AGENT = "QRShield-student-project/1.0"
_cache: dict[str, dict] = {}
_cache_lock = threading.Lock()


# --- Feeds ------------------------------------------------------------------------

def _load_feed(key: str) -> dict:
    """Load a feed file into memory once: {"urls": set, "domains": set}."""
    with _cache_lock:
        if key in _cache:
            return _cache[key]
        feed = FEEDS[key]
        urls, domains = set(), set()
        if feed["file"].exists():
            for line in feed["file"].read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip().lower()
                if not line or line.startswith("#"):
                    continue
                if feed["kind"] == "url":
                    urls.add(line.rstrip("/"))
                    host = line.split("://", 1)[-1].split("/", 1)[0].split("@")[-1].split(":")[0]
                    domains.add(host)
                else:
                    domains.add(line)
        _cache[key] = {"urls": urls, "domains": domains}
        return _cache[key]


def update_feeds() -> dict:
    """Download fresh copies of every feed. Returns {key: "ok"/error text}."""
    results = {}
    for key, feed in FEEDS.items():
        try:
            req = urllib.request.Request(feed["url"], headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=60) as resp:  # follows redirects
                data = resp.read()
            if len(data) < 100:
                raise ValueError("feed was empty")
            tmp = feed["file"].with_suffix(".tmp")
            tmp.write_bytes(data)
            tmp.replace(feed["file"])
            results[key] = "ok"
        except Exception as e:  # network down, site changed...
            results[key] = f"failed: {e}"
        with _cache_lock:
            _cache.pop(key, None)
    return results


def feed_status() -> list[dict]:
    out = []
    for key, feed in FEEDS.items():
        f = feed["file"]
        if f.exists():
            data = _load_feed(key)
            count = len(data["urls"]) if feed["kind"] == "url" else len(data["domains"])
            updated = datetime.fromtimestamp(f.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
        else:
            count, updated = 0, "never"
        out.append({"key": key, "name": feed["name"], "count": count, "updated": updated,
                    "unit": "links" if feed["kind"] == "url" else "domains"})
    return out


def _check_feed(key: str, url: str, host: str) -> dict:
    feed = FEEDS[key]
    if not feed["file"].exists():
        return {"tool": feed["name"], "status": "unavailable", "detail": "Feed not downloaded yet (Admin → Update feeds)."}
    data = _load_feed(key)
    if url.lower().rstrip("/") in data["urls"]:
        return {"tool": feed["name"], "status": "flagged", "detail": "This exact link is on the list of live phishing links."}
    # Shared services (sites.google.com...) appear in feeds because of ONE bad page:
    # on official brand domains only an exact link match counts.
    if host in data["domains"] and not official_brand(host):
        return {"tool": feed["name"], "status": "flagged", "detail": f"'{host}' is on the list of active phishing sites."}
    count = len(data["urls"]) if feed["kind"] == "url" else len(data["domains"])
    return {"tool": feed["name"], "status": "clean", "detail": f"Not among {count:,} known phishing {'links' if feed['kind'] == 'url' else 'domains'}."}


# --- RDAP domain age ----------------------------------------------------------------

def _rdap_age(domain: str) -> dict:
    tool = "RDAP domain age"
    try:
        req = urllib.request.Request(f"https://rdap.org/domain/{domain}",
                                     headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.load(resp)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"tool": tool, "status": "unknown",
                    "detail": "No public registration record (unregistered, taken down, or the registry has no RDAP)."}
        return {"tool": tool, "status": "unavailable", "detail": f"Lookup failed (HTTP {e.code})."}
    except Exception:
        return {"tool": tool, "status": "unavailable", "detail": "Lookup failed (no internet?)."}

    created = None
    for ev in data.get("events", []):
        if ev.get("eventAction") == "registration":
            created = ev.get("eventDate")
    if not created:
        return {"tool": tool, "status": "unknown", "detail": "Registry did not publish a creation date."}
    try:
        when = datetime.fromisoformat(created.replace("Z", "+00:00"))
    except ValueError:
        return {"tool": tool, "status": "unknown", "detail": f"Created {created}."}
    days = (datetime.now(timezone.utc) - when).days
    nice = when.strftime("%d %b %Y")
    if days < 30:
        return {"tool": tool, "status": "flagged", "days": days,
                "detail": f"Registered only {days} day(s) ago ({nice}). Scam sites are usually brand new."}
    if days < 180:
        return {"tool": tool, "status": "warn", "days": days, "detail": f"Fairly new domain: registered {nice} ({days} days ago)."}
    years = days // 365
    return {"tool": tool, "status": "clean", "days": days,
            "detail": f"Registered {nice} ({years} year{'s' if years != 1 else ''} ago)." if years else f"Registered {nice}."}


# --- DNS lookup --------------------------------------------------------------------------

def _resolve(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({i[4][0] for i in infos})


def _dns_lookup(host: str) -> dict:
    tool = "DNS lookup"
    try:
        ips = _resolve(host)
    except socket.gaierror:
        try:
            _resolve("google.com")  # are we online at all?
        except socket.gaierror:
            return {"tool": tool, "status": "unavailable", "detail": "No internet connection."}
        return {"tool": tool, "status": "flagged",
                "detail": f"'{host}' has no web address in DNS: the site is fake, parked, or already taken down."}
    except Exception:
        return {"tool": tool, "status": "unavailable", "detail": "Lookup failed."}
    private = [ip for ip in ips if ipaddress.ip_address(ip).is_private or ipaddress.ip_address(ip).is_loopback]
    if private:
        return {"tool": tool, "status": "flagged", "ips": ips,
                "detail": f"Points to a private/local address ({', '.join(private[:2])}). Public websites never do this."}
    return {"tool": tool, "status": "clean", "ips": ips, "detail": "Points to " + ", ".join(ips[:3])}


# --- Run everything --------------------------------------------------------------------

POINTS = {
    "OpenPhish": 80,
    "Phishing.Database": 70,
    "RDAP domain age": 30,
    "DNS lookup": 15,
}

_pool = ThreadPoolExecutor(max_workers=8)


def check(url: str, host: str, reg: str, is_ip: bool, online: bool = True) -> tuple[list[dict], list[Finding]]:
    """Run all tools. Returns (panel rows, findings that change the score)."""
    host = host.lower()
    rows = [_check_feed("openphish", url, host), _check_feed("phishdb", url, host)]

    if online and not is_ip:
        start = time.monotonic()
        # The age of a shared service (netlify.app, bit.ly...) says nothing about the page on it.
        shared = reg in FREE_HOSTING or reg in SHORTENERS
        futures = [None if shared else _pool.submit(_rdap_age, reg), _pool.submit(_dns_lookup, host)]
        for fut, tool in zip(futures, ("RDAP domain age", "DNS lookup")):
            if fut is None:
                rows.append({"tool": tool, "status": "skipped",
                             "detail": f"'{reg}' is a shared service, so its age says nothing about this page."})
                continue
            try:
                rows.append(fut.result(timeout=max(0.5, 7 - (time.monotonic() - start))))
            except FutureTimeout:
                rows.append({"tool": tool, "status": "unavailable", "detail": "Timed out."})
    else:
        reason = "Not a domain name (IP address)." if is_ip else "Online checks turned off."
        rows += [{"tool": "RDAP domain age", "status": "skipped", "detail": reason},
                 {"tool": "DNS lookup", "status": "skipped", "detail": reason}]

    findings = []
    for r in rows:
        if r["status"] == "flagged":
            pts = POINTS[r["tool"]]
            if r["tool"] == "RDAP domain age" and r.get("days", 99) < 7:
                pts += 10
            findings.append(Finding("intel_" + r["tool"].split()[0].lower().replace(".", ""),
                                    f"Threat intel: {r['tool']}", r["detail"], pts, "danger"))
        elif r["status"] == "warn":
            findings.append(Finding("intel_new_domain", f"Threat intel: {r['tool']}", r["detail"], 10, "warn"))
    return rows, findings
