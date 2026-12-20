"""QRShield web app (M4 phone connection + integration of all modules).

Run:  python app.py            -> http://<laptop-ip>:5000  (phone: take photo / upload / paste)
      python app.py --https    -> https://<laptop-ip>:5443 (also enables LIVE camera scanning;
                                   accept the self-signed certificate warning on the phone)
"""
import argparse
import base64
import io
import secrets
import socket
import time
from collections import defaultdict
from functools import wraps

import qrcode
from flask import (Flask, abort, flash, jsonify, redirect, render_template, request, send_file,
                   session, url_for)

from qrshield import config, qr_decoder, reports, risk_scoring, scan_log, threat_intel, url_analyzer
from qrshield.team import TEAM

app = Flask(__name__)
app.config.update(
    SECRET_KEY=config.secret_key(),
    MAX_CONTENT_LENGTH=15 * 1024 * 1024,  # phone photos
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)
scan_log.init_db()
LEVEL_ORDER = {"Low": 0, "Medium": 1, "High": 2}


# --- Security plumbing: CSRF + headers ----------------------------------------

def csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token
app.jinja_env.globals["team_members"] = TEAM


@app.before_request
def _check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf") or request.headers.get("X-CSRF-Token", "")
        if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
            abort(400, "Security token missing or expired. Go back, refresh the page and try again.")


@app.after_request
def _security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; "
        "style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["X-Frame-Options"] = "DENY"
    return resp


@app.errorhandler(413)
def _too_big(_e):
    flash("That image is too large (max 15 MB).", "error")
    return redirect(url_for("index"))


# --- Helpers --------------------------------------------------------------------

def lan_ip() -> str:
    """The laptop's Wi-Fi address (no packets are actually sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def _port_open(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.2)
        return s.connect_ex(("127.0.0.1", port)) == 0


def _qr_data_uri(text: str) -> str:
    buf = io.BytesIO()
    qrcode.make(text, box_size=6, border=2).save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


def _run_scan(text: str, source: str, scanner: dict | None = None, image: bytes | None = None):
    text = (text or "").strip()
    if not text:
        flash("Nothing to scan.", "error")
        return redirect(url_for("index"))
    if len(text) > 4000:
        flash("That is too long to be a QR code link.", "error")
        return redirect(url_for("index"))
    assessment = risk_scoring.assess(text, online=app.config.get("ONLINE_CHECKS", False))
    scan_id = scan_log.add_scan(source, assessment, scanner=scanner, image=image)
    # Keep the full link in the user's session so "Open" works even in privacy mode.
    session["last_scan"] = {"id": scan_id, "url": assessment["url"] if assessment["openable"] else None,
                            "details": assessment["details"]}
    return redirect(url_for("result", scan_id=scan_id))


def _is_local_request() -> bool:
    return request.remote_addr in ("127.0.0.1", "::1")


# --- Scanning ---------------------------------------------------------------------

@app.get("/")
def index():
    connect = None
    if _is_local_request():
        scheme = request.scheme
        port = request.host.rsplit(":", 1)[-1] if ":" in request.host else ("443" if scheme == "https" else "80")
        # Phones need HTTPS for the live camera: send them to the HTTPS server if it is running.
        if scheme == "http" and _port_open(5443):
            scheme, port = "https", "5443"
        phone_url = f"{scheme}://{lan_ip()}:{port}/"
        connect = {"url": phone_url, "qr": _qr_data_uri(phone_url)}
    return render_template("index.html", connect=connect, stats=scan_log.stats())


@app.post("/scan/image")
def scan_image():
    file = request.files.get("image")
    if not file or not file.filename:
        flash("Choose or take a photo of a QR code first.", "error")
        return redirect(url_for("index"))
    try:
        res = qr_decoder.scan_image_bytes(file.read())
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("index"))
    texts = res["texts"]
    if not texts:
        flash("No QR code found. Hold the phone steady, fill the frame with the QR code and try again.", "error")
        return redirect(url_for("index"))
    if len(texts) > 1:
        flash(f"{len(texts)} QR codes were found in the photo; showing the first one (green box).", "info")
    return _run_scan(texts[0], request.form.get("source", "photo"), _scanner_info(res), qr_decoder.annotate(res))


def _scanner_info(res: dict) -> dict:
    h, w = res["image"].shape[:2]
    return {"method": res["method"], "ms": res["ms"], "count": len(res["texts"]), "tries": res["tries"],
            "size": f"{w}×{h}"}


# Live camera: the frame that contained the QR code, kept until the scan is saved (per browser).
_pending_live: dict[str, tuple[str, bytes, dict, float]] = {}


@app.post("/scan/text")
def scan_text():
    text, source = request.form.get("text", ""), request.form.get("source", "manual")
    scanner = image = None
    if source == "live-camera":
        pending = _pending_live.pop(session.get("csrf", ""), None)
        if pending and pending[0] == text.strip() and time.time() - pending[3] < 120:
            _, image, scanner, _ = pending
    return _run_scan(text, source, scanner, image)


@app.post("/api/decode")
def api_decode():
    """Live camera: the browser sends a frame, we answer with any QR text found."""
    file = request.files.get("frame")
    if not file:
        return jsonify(found=False)
    try:
        res = qr_decoder.scan_image_bytes(file.read())
    except ValueError:
        return jsonify(found=False)
    if not res["texts"]:
        return jsonify(found=False)
    _pending_live[session.get("csrf", "")] = (res["texts"][0].strip(), qr_decoder.annotate(res),
                                              _scanner_info(res), time.time())
    return jsonify(found=True, text=res["texts"][0])


@app.get("/scan-image/<int:scan_id>.jpg")
def scan_image_file(scan_id: int):
    path = scan_log.image_path(scan_id)
    if not path.exists():
        abort(404)
    return send_file(path, mimetype="image/jpeg", max_age=3600)


@app.get("/result/<int:scan_id>")
def result(scan_id: int):
    scan = scan_log.get_scan(scan_id)
    if not scan:
        abort(404)
    last = session.get("last_scan") or {}
    is_last = last.get("id") == scan_id
    open_url = last.get("url") if is_last else None
    details = scan["details"] or (last.get("details", {}) if is_last else {})
    # The full link: from this browser's session, or from history if privacy mode didn't mask it.
    full_url = open_url or (scan["content"] if scan["payload_type"] == "url" and not scan["content"].endswith("…") else None)
    xray = url_analyzer.url_xray(full_url) if full_url else None
    look = None
    for f in scan["findings"]:
        d = f.get("data") or {}
        if d.get("type") == "typo":
            look = {**d, "diff": url_analyzer.lookalike_diff(d["fake"], d["real"])}
            break
        if d.get("type") in ("impersonation", "punycode"):
            look = d
            break
    breakdown = sorted([f for f in scan["findings"] if f["points"]], key=lambda f: -f["points"])
    max_pts = max([abs(f["points"]) for f in breakdown], default=1)
    return render_template("result.html", scan=scan, open_url=open_url, details=details, xray=xray, look=look,
                           gauge=risk_scoring.gauge_geometry(scan["score"]), breakdown=breakdown, max_pts=max_pts)


@app.get("/dashboard")
def dashboard():
    data = scan_log.dashboard_data()
    stats = scan_log.stats()
    donut, offset = [], 25.0  # start at 12 o'clock
    for lvl in ("High", "Medium", "Low"):
        pct = (stats[lvl] / stats["total"] * 100) if stats["total"] else 0
        donut.append({"level": lvl, "pct": pct, "offset": offset})
        offset -= pct
    max_day = max([d["Low"] + d["Medium"] + d["High"] for d in data["per_day"]], default=0) or 1
    max_sign = max([n for _, n in data["top_signs"]], default=1)
    return render_template("dashboard.html", stats=stats, data=data, donut=donut, max_day=max_day, max_sign=max_sign)


# --- History, reports, tips ----------------------------------------------------------

@app.get("/history")
def history():
    return render_template("history.html", scans=scan_log.list_scans(), chain=scan_log.verify_chain(),
                           stats=scan_log.stats(), view="list")


@app.get("/history/chain")
def history_chain():
    return render_template("chain.html", blocks=scan_log.chain_blocks(), chain=scan_log.verify_chain(), view="chain")


@app.get("/report/<int:scan_id>.pdf")
def report_scan(scan_id: int):
    scan = scan_log.get_scan(scan_id)
    if not scan:
        abort(404)
    pdf = reports.scan_report_pdf(scan, scan_log.verify_chain())
    return send_file(io.BytesIO(pdf), mimetype="application/pdf", as_attachment=True,
                     download_name=f"qrshield-report-{scan_id}.pdf")


@app.get("/report/history.pdf")
def report_history():
    pdf = reports.history_report_pdf(scan_log.list_scans(1000), scan_log.stats(), scan_log.verify_chain())
    return send_file(io.BytesIO(pdf), mimetype="application/pdf", as_attachment=True,
                     download_name="qrshield-history.pdf")


@app.get("/tips")
def tips():
    return render_template("tips.html", tips=reports.TIPS)


@app.get("/team")
def team():
    return render_template("team.html", team=TEAM)


# --- Admin (blocklist + privacy) -------------------------------------------------------

_failed_logins: dict[str, list[float]] = defaultdict(list)
MAX_ATTEMPTS, WINDOW = 5, 300


def admin_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if not session.get("admin"):
            return redirect(url_for("admin_login"))
        return view(*a, **kw)
    return wrapper


@app.route("/admin/setup", methods=["GET", "POST"])
def admin_setup():
    if scan_log.admin_exists():
        return redirect(url_for("admin_login"))
    if not _is_local_request():
        abort(403, "Create the first admin account from the laptop itself (http://localhost).")
    if request.method == "POST":
        user = request.form.get("username", "").strip()
        pw = request.form.get("password", "")
        if len(user) < 3 or len(pw) < 8:
            flash("Username needs 3+ characters and password 8+ characters.", "error")
        else:
            scan_log.create_admin(user, pw)
            flash("Admin account created. Please log in.", "info")
            return redirect(url_for("admin_login"))
    return render_template("admin_setup.html")


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    if not scan_log.admin_exists():
        return redirect(url_for("admin_setup"))
    if request.method == "POST":
        ip = request.remote_addr or "?"
        now = time.time()
        _failed_logins[ip] = [t for t in _failed_logins[ip] if now - t < WINDOW]
        if len(_failed_logins[ip]) >= MAX_ATTEMPTS:
            flash("Too many failed attempts. Wait 5 minutes.", "error")
        elif scan_log.check_admin(request.form.get("username", ""), request.form.get("password", "")):
            session.clear()
            session["admin"] = request.form["username"]
            return redirect(url_for("admin"))
        else:
            _failed_logins[ip].append(now)
            flash("Wrong username or password.", "error")
    return render_template("admin_login.html")


@app.post("/admin/logout")
def admin_logout():
    session.pop("admin", None)
    return redirect(url_for("index"))


@app.get("/admin")
@admin_required
def admin():
    return render_template("admin.html", blocklist=sorted(risk_scoring.load_blocklist()),
                           privacy=scan_log.privacy_mode(), chain=scan_log.verify_chain(),
                           sb_enabled=bool(config.SAFE_BROWSING_API_KEY), feeds=threat_intel.feed_status())


@app.post("/admin/feeds")
@admin_required
def admin_feeds():
    results = threat_intel.update_feeds()
    for key, res in results.items():
        name = threat_intel.FEEDS[key]["name"]
        flash(f"{name}: updated." if res == "ok" else f"{name}: {res}", "info" if res == "ok" else "error")
    return redirect(url_for("admin"))


@app.post("/admin/blocklist")
@admin_required
def admin_blocklist():
    domain = risk_scoring.normalize_domain(request.form.get("domain", ""))
    bl = risk_scoring.load_blocklist()
    if request.form.get("action") == "remove":
        bl.discard(domain)
        flash(f"Removed {domain}", "info")
    elif domain and "." in domain:
        bl.add(domain)
        flash(f"Blocked {domain}", "info")
    else:
        flash("Enter a valid domain, e.g. evil-site.xyz", "error")
    risk_scoring.save_blocklist(bl)
    return redirect(url_for("admin"))


@app.post("/admin/privacy")
@admin_required
def admin_privacy():
    scan_log.set_setting("privacy_mode", "1" if request.form.get("privacy") == "on" else "0")
    flash("Privacy setting saved.", "info")
    return redirect(url_for("admin"))


# --- Entry point --------------------------------------------------------------------------

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="QRShield server")
    ap.add_argument("--https", action="store_true", help="enable HTTPS (needed for live camera on phones)")
    ap.add_argument("--port", type=int, default=None)
    ap.add_argument("--online", action="store_true", help="enable optional network-based threat checks")
    args = ap.parse_args()
    app.config["ONLINE_CHECKS"] = args.online
    port = args.port or (5443 if args.https else 5000)
    scheme = "https" if args.https else "http"
    ip = lan_ip()
    print("\n  QRShield is running")
    print(f"  Laptop : {scheme}://localhost:{port}")
    print(f"  Phone  : {scheme}://{ip}:{port}   (same Wi-Fi; or scan the QR on the laptop page)")
    if args.https:
        print("  Note   : the phone will warn about the certificate - choose 'Show details' / 'Advanced' -> continue.")
    print()
    app.run(host="0.0.0.0", port=port, ssl_context="adhoc" if args.https else None, threaded=True, debug=False)
