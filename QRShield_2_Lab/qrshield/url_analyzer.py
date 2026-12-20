"""M2: URL Analyzer.

Checks a link for phishing warning signs WITHOUT visiting it.
Each check returns a Finding with points (positive = riskier).
"""
import difflib
import ipaddress
import re
from dataclasses import asdict, dataclass
from urllib.parse import parse_qsl, unquote, urlsplit

from .brands import BRANDS

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rebrand.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id", "t.ly", "v.gd", "bitly.com",
    "shorte.st", "adf.ly", "qrco.de", "qr.link", "lnkd.in", "u.to", "clck.ru",
}

SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "country", "work",
    "rest", "icu", "buzz", "monster", "cam", "surf", "support", "quest", "sbs", "cfd",
    "lol", "online", "site", "live", "shop", "info", "loan", "win", "bid", "review",
}

# Suffixes where the registered domain has three labels (e.g. bank.com.pk)
MULTI_PART_SUFFIXES = {
    "com.pk", "edu.pk", "gov.pk", "org.pk", "net.pk", "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "co.in", "co.jp", "com.br", "com.cn", "co.za", "com.tr", "com.sa", "co.nz",
    # free sub-domain services: each name under them belongs to a different person
    "eu.cc", "us.kg", "pp.ua", "eu.org", "com.de", "co.uz", "in.net", "ix.tc", "dpdns.org", "qzz.io",
}

PHISHING_WORDS = [
    "login", "log-in", "signin", "sign-in", "verify", "verification", "secure", "account",
    "update", "confirm", "banking", "password", "wallet", "suspend", "unlock", "billing",
    "invoice", "refund", "prize", "winner", "gift", "free", "bonus", "urgent", "otp", "kyc",
    "pay-now", "paynow", "payment", "challan", "penalty", "customs", "parcel", "reward",
]

DANGEROUS_EXTENSIONS = (".apk", ".exe", ".scr", ".bat", ".cmd", ".msi", ".dmg", ".jar",
                        ".vbs", ".ps1", ".js", ".hta", ".iso", ".zip", ".rar", ".7z")

# Free website builders, hosting and tunnels: anyone can make "paypal-login.netlify.app" in minutes.
FREE_HOSTING = {
    "000webhostapp.com", "weebly.com", "weeblysite.com", "wixsite.com", "blogspot.com", "github.io",
    "netlify.app", "vercel.app", "web.app", "firebaseapp.com", "pages.dev", "workers.dev",
    "glitch.me", "repl.co", "replit.app", "herokuapp.com", "onrender.com", "ngrok.io", "ngrok-free.app",
    "ngrok.app", "trycloudflare.com", "loca.lt", "serveo.net", "square.site", "godaddysites.com",
    "webflow.io", "framer.app", "carrd.co", "wordpress.com", "sharepoint.com", "ipfs.io", "dweb.link",
    "r2.dev", "azurewebsites.net", "appspot.com", "surge.sh", "tiiny.site", "jimdosite.com",
    "eu.cc", "us.kg", "pp.ua", "eu.org", "co.uz", "ix.tc", "dpdns.org", "qzz.io",
}

REDIRECT_PARAMS = {"url", "redirect", "redirect_uri", "redirect_url", "next", "target", "dest",
                   "destination", "continue", "return", "returnurl", "return_to", "goto", "out"}

# Characters scammers swap in to make a domain look like a brand
_LOOKALIKE = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g"})


@dataclass
class Finding:
    code: str
    title: str
    detail: str
    points: int
    kind: str = "warn"  # danger | warn | info | good
    data: dict | None = None  # extra info for the result page (e.g. look-alike comparison)

    def to_dict(self) -> dict:
        d = asdict(self)
        if d["data"] is None:
            del d["data"]
        return d


def registered_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def levenshtein(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _is_official(host: str, domains: list[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def official_brand(host: str) -> str | None:
    for brand, domains in BRANDS.items():
        if _is_official(host, domains):
            return brand
    return None


# Real words one letter away from a brand (finance/binance, stream/steam) - not typosquats.
COMMON_WORDS = {"finance", "stream", "streams", "apply", "applet", "applied", "goggle", "goggles",
                "amazing", "fedexx", "telegram", "linked", "steal", "steak", "steer"}


def _normalize(label: str) -> str:
    return label.translate(_LOOKALIKE).replace("rn", "m").replace("vv", "w")


def _brand_check(host: str, reg: str, path: str) -> Finding | None:
    """Spot brand names used on a domain the brand does not own."""
    tokens = [t for t in re.split(r"[.\-_]", host) if t]

    for brand, domains in BRANDS.items():
        official = ", ".join(domains)
        for tok in tokens:
            # 1) Brand name used inside someone else's domain: paypal-secure.com, paypal.com.verify.top
            if tok == brand or (len(brand) >= 5 and tok.startswith(brand)) or (len(brand) >= 6 and brand in tok):
                return Finding("brand_impersonation", f"Pretends to be {brand.title()}",
                               f"The link uses the name '{brand}' but the real site is '{reg}', "
                               f"not {brand.title()}'s official domain ({official}).", 60, "danger",
                               {"type": "impersonation", "brand": brand.title(), "fake": host, "real": domains[0]})
            # 2) Look-alike spelling: paypa1.com, rnicrosoft.com, gooogle.com
            if len(brand) >= 5 and tok not in COMMON_WORDS:
                norm = _normalize(tok)
                if norm == brand or levenshtein(tok, brand) == 1 or levenshtein(norm, brand) == 1:
                    return Finding("typosquatting", f"Look-alike of {brand.title()} (typosquatting)",
                                   f"'{tok}' in '{host}' is spelled almost like {brand.title()} ({official}). "
                                   "Scammers swap letters (e.g. 1 for l, rn for m) to trick you.", 60, "danger",
                                   {"type": "typo", "brand": brand.title(), "fake": tok, "real": brand,
                                    "official": domains[0], "host": host})
    # 3) Brand only in the path: evil.com/paypal/login
    low_path = path.lower()
    for brand in BRANDS:
        if len(brand) >= 5 and brand in low_path:
            return Finding("brand_in_path", f"Mentions {brand.title()} in the path",
                           f"The page path mentions '{brand}' but the site is '{reg}'.", 20, "warn")
    return None


def analyze_url(raw_url: str, scheme_added: bool = False, _depth: int = 0) -> dict:
    """Analyse a URL. Returns {"url", "host", "registered_domain", "findings": [Finding...]}."""
    url = raw_url.strip()
    findings: list[Finding] = []
    result = {"url": url, "host": "", "registered_domain": "", "findings": findings}

    scheme = url.split(":", 1)[0].lower()
    if scheme in ("javascript", "data", "vbscript", "file"):
        findings.append(Finding("dangerous_scheme", f"Dangerous link type '{scheme}:'",
                                "This is not a web page. It can run code or show fake content directly.", 90, "danger"))
        return result

    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        findings.append(Finding("malformed", "Malformed link", "The link is broken or deliberately confusing.", 40, "danger"))
        return result

    host = (parts.hostname or "").rstrip(".").lower()
    result["host"] = host
    if not host:
        findings.append(Finding("malformed", "No website address", "The link has no valid host name.", 40, "danger"))
        return result

    if parts.scheme.lower() not in ("http", "https"):
        findings.append(Finding("odd_scheme", f"Unusual link type '{parts.scheme}:'",
                                "This opens an app or protocol instead of a normal web page.", 25, "warn"))

    # --- Host checks -------------------------------------------------------
    is_ip = False
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        is_ip = True
        where = "a device on the local network" if ip.is_private else "a raw server address"
        findings.append(Finding("ip_host", "Uses an IP address instead of a name",
                                f"Real companies use domain names. This link points to {where} ({host}).", 35, "danger"))
    except ValueError:
        if re.fullmatch(r"(0x[0-9a-f]+|\d{8,10})", host):
            is_ip = True
            findings.append(Finding("ip_host", "Hidden IP address",
                                    "The host is an IP address written in a disguised number format.", 40, "danger"))

    reg = host if is_ip else registered_domain(host)
    result["registered_domain"] = reg
    result["is_ip"] = is_ip

    if "@" in parts.netloc:
        findings.append(Finding("userinfo", "Hides the real destination with '@'",
                                f"Browsers ignore everything before '@'. The real site is '{host}'.", 40, "danger"))

    if any(label.startswith("xn--") for label in host.split(".")):
        try:
            shown = host.encode("ascii").decode("idna")
        except Exception:
            shown = host
        findings.append(Finding("punycode", "Uses look-alike international letters",
                                f"The domain is encoded (punycode) and displays as '{shown}'. "
                                "Letters from other alphabets can copy real brand names.", 35, "danger",
                                {"type": "punycode", "shown": shown, "encoded": host}))
    elif not host.isascii():
        findings.append(Finding("unicode_host", "Contains non-English look-alike letters",
                                "Some letters may come from other alphabets (e.g. Cyrillic 'а').", 35, "danger"))

    if port and port not in (80, 443):
        findings.append(Finding("odd_port", f"Unusual port :{port}", "Normal websites don't need a special port.", 10, "warn"))

    if parts.scheme.lower() == "http":
        findings.append(Finding("no_https", "No HTTPS (not encrypted)",
                                "Anything you type (passwords, card numbers) can be read by others on the network.", 20, "warn"))
    elif parts.scheme.lower() == "https":
        findings.append(Finding("https", "Uses HTTPS",
                                "The connection is encrypted. Note: many phishing sites also use HTTPS.", 0, "good"))
    if scheme_added:
        findings.append(Finding("no_scheme", "Link has no http/https prefix",
                                "We assumed https:// to analyse it.", 0, "info"))

    if not is_ip:
        if reg in SHORTENERS:
            findings.append(Finding("shortener", "Shortened link hides the destination",
                                    f"'{reg}' is a link shortener. The real website is hidden until you open it.", 30, "warn"))

        tld = host.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            findings.append(Finding("suspicious_tld", f"Risky domain ending '.{tld}'",
                                    f"'.{tld}' domains are cheap and often used for scams.", 15, "warn"))

        sub_count = len(host.split(".")) - len(reg.split("."))
        if host.startswith("www."):
            sub_count -= 1
        if sub_count >= 3:
            findings.append(Finding("many_subdomains", "Too many sub-domains",
                                    f"'{host}' has {sub_count} extra parts, a trick to hide the real domain '{reg}'.", 15, "warn"))

        if reg.split(".")[0].count("-") >= 2 and not reg.startswith("xn--"):
            findings.append(Finding("hyphens", "Many hyphens in the domain",
                                    "Domains like 'secure-login-account.com' are a common phishing pattern.", 10, "warn"))

        hosting = next((d for d in FREE_HOSTING if host == d or host.endswith("." + d)), None)
        if hosting and host != hosting:
            findings.append(Finding("free_hosting", "Built on a free website/tunnel service",
                                    f"'{host}' is a free page on '{hosting}'. Anyone can create one in minutes, "
                                    "so scammers use them for throw-away fake login pages.", 20, "warn"))

        label = reg.split(".")[0]
        if re.search(r"(^|[-.])(https?|www)-|-(https?|www)[-.]", host.removeprefix("www.")):
            findings.append(Finding("fake_protocol", "Fake 'https' or 'www' inside the name",
                                    f"'{host}' puts 'https'/'www' in the domain name itself to look official.", 20, "warn"))

        consonant_run = max((len(m) for m in re.findall(r"[^aeiouy\-]+", label)), default=0)
        digits = sum(c.isdigit() for c in label)
        if len(label) >= 8 and (consonant_run >= 6 or (digits >= 3 and digits / len(label) >= 0.3)):
            findings.append(Finding("random_domain", "Random-looking domain name",
                                    f"'{label}' looks like random letters/numbers. Malware and scam campaigns "
                                    "generate domains like this automatically.", 15, "warn"))

        brand = official_brand(host)
        if brand:
            findings.append(Finding("official_domain", f"Official {brand.title()} domain",
                                    f"'{reg}' belongs to {brand.title()}.", -30, "good"))
        else:
            bf = _brand_check(host, reg, parts.path)
            if bf:
                findings.append(bf)

    # --- Path / query checks ------------------------------------------------
    decoded = unquote(url).lower()
    words = [w for w in PHISHING_WORDS if w in decoded.split("//", 1)[-1]]
    if words:
        findings.append(Finding("phishing_words", "Uses pressure or login words",
                                "Contains: " + ", ".join(words[:6]) + ". Scams use these to rush you.",
                                min(6 * len(words), 20), "warn"))

    for key, value in parse_qsl(parts.query, keep_blank_values=True):
        if key.lower() in REDIRECT_PARAMS and re.match(r"^(https?:)?//", unquote(value), re.I):
            target = unquote(value)
            findings.append(Finding("open_redirect", "Redirects you to another site",
                                    f"The '{key}' parameter sends you on to: {target[:80]}", 25, "warn"))
            # A trusted site that forwards you elsewhere is not trusted any more: drop the bonus
            # and judge the real destination instead.
            findings[:] = [f for f in findings if f.code != "official_domain"]
            if _depth == 0:
                inner = analyze_url(target if "://" in target else "https:" + target, _depth=1)
                bad = [f for f in inner["findings"] if f.points > 0]
                if bad:
                    findings.append(Finding("redirect_target", f"Redirect destination '{inner['host']}' looks risky",
                                            "Destination problems: " + ", ".join(f.title for f in bad[:4]),
                                            min(sum(f.points for f in bad), 60), "danger"))
            break

    if "//" in parts.path:
        findings.append(Finding("double_slash", "Strange '//' inside the path", "Often used to hide redirects.", 10, "warn"))

    if url.count("%") > 6:
        findings.append(Finding("encoded", "Heavily encoded link", "Encoding can hide the real text of the link.", 10, "warn"))

    if parts.path.lower().endswith(DANGEROUS_EXTENSIONS):
        ext = parts.path.lower().rsplit(".", 1)[-1]
        findings.append(Finding("download", f"Downloads a .{ext} file",
                                "Opening this will download an app or program. It could be malware.", 50, "danger"))

    if len(url) > 200:
        findings.append(Finding("very_long", "Very long link", f"{len(url)} characters. Long links can hide tricks.", 10, "warn"))
    elif len(url) > 100:
        findings.append(Finding("long", "Long link", f"{len(url)} characters.", 5, "warn"))

    return result


# --- Visual helpers for the result page (Mahrosh) ---------------------------------------

def url_xray(url: str) -> dict | None:
    """Split a link into colored parts so users can see which part is the REAL website.

    Returns {"parts": [{"text", "role", "label"}], "real": registered domain} or None.
    roles: scheme-ok, scheme-bad, decoy, sub, real, port, path, query
    """
    try:
        p = urlsplit(url.strip())
        host = (p.hostname or "").lower()
        port = p.port
    except ValueError:
        return None
    if p.scheme.lower() not in ("http", "https") or not host:
        return None

    parts = []
    secure = p.scheme.lower() == "https"
    parts.append({"text": p.scheme.lower() + "://", "role": "scheme-ok" if secure else "scheme-bad",
                  "label": "Encrypted (HTTPS)" if secure else "NOT encrypted (HTTP)"})
    if "@" in p.netloc:
        parts.append({"text": p.netloc.rsplit("@", 1)[0] + "@", "role": "decoy",
                      "label": "Decoy: the browser ignores everything before @"})
    try:
        ipaddress.ip_address(host.strip("[]"))
        reg, sub = host, ""
    except ValueError:
        reg = registered_domain(host)
        sub = host[: -len(reg)] if host != reg else ""
    real_label = "REAL website: this decides who you are talking to"
    if reg in FREE_HOSTING and sub:
        # On free hosting, the page name in front belongs to whoever signed up for it.
        labels = sub.rstrip(".").split(".")
        reg = labels[-1] + "." + reg
        sub = ".".join(labels[:-1]) + "." if len(labels) > 1 else ""
        real_label = "REAL website: a free page anyone can create on this service"
    if sub:
        parts.append({"text": sub, "role": "sub", "label": "Sub-domain: the owner can type anything here"})
    parts.append({"text": reg, "role": "real", "label": real_label})
    if port:
        parts.append({"text": f":{port}", "role": "port", "label": "Port number"})
    if p.path and p.path != "/":
        parts.append({"text": p.path, "role": "path", "label": "Page on that website"})
    if p.query:
        parts.append({"text": "?" + p.query, "role": "query", "label": "Extra data sent to the website"})
    return {"parts": parts, "real": reg}


def lookalike_diff(fake: str, real: str) -> dict:
    """Mark which letters differ between a fake name and the real brand (for red highlighting)."""
    fake_chars, real_chars = [], []
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, fake, real).get_opcodes():
        same = op == "equal"
        fake_chars += [{"c": c, "diff": not same} for c in fake[i1:i2]]
        real_chars += [{"c": c, "diff": not same} for c in real[j1:j2]]
    changes = []
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, fake, real).get_opcodes():
        if op == "replace":
            changes.append(f"'{fake[i1:i2]}' instead of '{real[j1:j2]}'")
        elif op == "insert":
            changes.append(f"missing '{real[j1:j2]}'")
        elif op == "delete":
            changes.append(f"extra '{fake[i1:i2]}'")
    return {"fake": fake_chars, "real": real_chars, "changes": changes}
