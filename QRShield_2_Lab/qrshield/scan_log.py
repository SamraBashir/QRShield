"""M4 (logs): Tamper-evident scan history in SQLite.

Every record stores the SHA-256 hash of (previous hash + its own data), forming
a hash chain. Changing or deleting any old record breaks the chain, which
verify_chain() detects. This is the "Integrity" part of the CIA triad.
Also stores admin accounts (bcrypt-hashed passwords) and settings.
"""
import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from urllib.parse import urlsplit

import bcrypt

from . import config

GENESIS_HASH = "0" * 64
HASHED_FIELDS = ("timestamp", "source", "payload_type", "content", "content_sha256",
                 "risk_level", "score", "findings")
_lock = threading.Lock()


@contextmanager
def _conn():
    """Open the database, commit on success, and always close it."""
    c = sqlite3.connect(config.DB_PATH)
    c.row_factory = sqlite3.Row
    try:
        with c:
            yield c
    finally:
        c.close()


def init_db() -> None:
    with _conn() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            source TEXT NOT NULL,
            payload_type TEXT NOT NULL,
            content TEXT NOT NULL,
            content_sha256 TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            score INTEGER NOT NULL,
            findings TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            record_hash TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS admins (
            username TEXT PRIMARY KEY,
            password_hash BLOB NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        """)
        cols = {r["name"] for r in c.execute("PRAGMA table_info(scans)")}
        if "extra" not in cols:  # added later: card details, threat intel, scanner info
            c.execute("ALTER TABLE scans ADD COLUMN extra TEXT")
    IMAGES_DIR.mkdir(exist_ok=True)


IMAGES_DIR = config.DATA_DIR / "scan_images"


def image_path(scan_id: int):
    return IMAGES_DIR / f"{int(scan_id)}.jpg"


# --- Settings / privacy ---------------------------------------------------------

def get_setting(key: str, default: str = "") -> str:
    with _conn() as c:
        row = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(key: str, value: str) -> None:
    with _conn() as c:
        c.execute("INSERT INTO settings(key, value) VALUES(?, ?) "
                  "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))


def privacy_mode() -> bool:
    """True = store only a masked link (site name) instead of the full content."""
    return get_setting("privacy_mode", "0") == "1"


def mask_content(content: str, payload_type: str) -> str:
    if payload_type == "url":
        try:
            p = urlsplit(content)
            if p.hostname:
                return f"{p.scheme}://{p.hostname}/…"
        except ValueError:
            pass
    return content[:4] + "…" if len(content) > 4 else "…"


# --- Hash chain ---------------------------------------------------------------------

def compute_hash(prev_hash: str, record: dict) -> str:
    fields = {k: record[k] for k in HASHED_FIELDS}
    if record.get("extra") is not None:  # older records have no extra column value
        fields["extra"] = record["extra"]
    data = json.dumps(fields, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256((prev_hash + data).encode("utf-8")).hexdigest()


def add_scan(source: str, assessment: dict, scanner: dict | None = None, image: bytes | None = None) -> int:
    """Save a scan. scanner = info about how the QR was read; image = annotated JPEG (skipped in privacy mode)."""
    full = assessment["content"]
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": source,
        "payload_type": assessment["payload_type"],
        "content": mask_content(full, assessment["payload_type"]) if privacy_mode() else full,
        "content_sha256": hashlib.sha256(full.encode("utf-8")).hexdigest(),
        "risk_level": assessment["risk_level"],
        "score": int(assessment["score"]),
        "findings": json.dumps(assessment["findings"], ensure_ascii=False),
        "extra": json.dumps({"details": {} if privacy_mode() else assessment.get("details", {}),
                             "intel": assessment.get("intel", []),
                             "scanner": scanner}, ensure_ascii=False),
    }
    with _lock, _conn() as c:
        row = c.execute("SELECT record_hash FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["record_hash"] if row else GENESIS_HASH
        record["prev_hash"] = prev
        record["record_hash"] = compute_hash(prev, record)
        cols = ", ".join(record)
        cur = c.execute(f"INSERT INTO scans ({cols}) VALUES ({', '.join('?' * len(record))})",
                        tuple(record.values()))
        scan_id = cur.lastrowid
    if image and not privacy_mode():
        image_path(scan_id).write_bytes(image)
    return scan_id


def _row_to_dict(row: sqlite3.Row) -> dict:
    d = dict(row)
    d["findings"] = json.loads(d["findings"])
    extra = json.loads(d.get("extra") or "{}")
    d["details"] = extra.get("details") or {}
    d["intel"] = extra.get("intel") or []
    d["scanner"] = extra.get("scanner")
    d["has_image"] = image_path(d["id"]).exists()
    return d


def get_scan(scan_id: int) -> dict | None:
    with _conn() as c:
        row = c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    return _row_to_dict(row) if row else None


def list_scans(limit: int = 200) -> list[dict]:
    with _conn() as c:
        rows = c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [_row_to_dict(r) for r in rows]


def stats() -> dict:
    with _conn() as c:
        rows = c.execute("SELECT risk_level, COUNT(*) n FROM scans GROUP BY risk_level").fetchall()
    out = {"Low": 0, "Medium": 0, "High": 0}
    out.update({r["risk_level"]: r["n"] for r in rows})
    out["total"] = sum(out.values())
    return out


def verify_chain() -> dict:
    """Recompute every hash. Returns {"ok", "count", "broken_at", "reason"}."""
    prev = GENESIS_HASH
    count = 0
    with _conn() as c:
        rows = c.execute("SELECT * FROM scans ORDER BY id").fetchall()
    for row in rows:
        rec = dict(row)
        count += 1
        if rec["prev_hash"] != prev:
            return {"ok": False, "count": count, "broken_at": rec["id"],
                    "reason": "A record before this one was deleted or changed."}
        if compute_hash(prev, rec) != rec["record_hash"]:
            return {"ok": False, "count": count, "broken_at": rec["id"],
                    "reason": "This record's data was modified after it was saved."}
        prev = rec["record_hash"]
    return {"ok": True, "count": count, "broken_at": None, "reason": ""}


def chain_blocks(limit: int = 60) -> list[dict]:
    """Every record as a 'block' with its own status, for the visual hash chain.

    status: ok | modified (its data no longer matches its hash) | link_broken (the record
    before it was changed or deleted) | untrusted (comes after a break)
    """
    with _conn() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM scans ORDER BY id").fetchall()]
    blocks, prev, broken = [], GENESIS_HASH, False
    for rec in rows:
        recomputed = compute_hash(rec["prev_hash"], rec)
        if recomputed != rec["record_hash"]:
            status, broken = "modified", True
        elif rec["prev_hash"] != prev:
            status, broken = "link_broken", True
        elif broken:
            status = "untrusted"
        else:
            status = "ok"
        blocks.append({"id": rec["id"], "timestamp": rec["timestamp"], "risk_level": rec["risk_level"],
                       "content": rec["content"], "prev_hash": rec["prev_hash"], "record_hash": rec["record_hash"],
                       "recomputed": recomputed, "status": status})
        prev = rec["record_hash"]
    return blocks[-limit:]


# Group findings whose title includes a name (brand, TLD, port...) under one label.
_SIGN_NAMES = {
    "typosquatting": "Look-alike brand name", "brand_impersonation": "Pretends to be a brand",
    "brand_in_path": "Brand name in the path", "suspicious_tld": "Risky domain ending",
    "download": "Downloads an app/file", "odd_port": "Unusual port", "odd_scheme": "Unusual link type",
    "dangerous_scheme": "Dangerous link type", "redirect_target": "Redirects to a risky site",
    "wifi": "Wi-Fi network",
}


def dashboard_data(days: int = 14) -> dict:
    """Numbers for the dashboard charts."""
    from collections import Counter
    from datetime import date, timedelta

    with _conn() as c:
        rows = c.execute("SELECT timestamp, risk_level, payload_type, source, findings FROM scans").fetchall()
    today = date.today()
    day_keys = [(today - timedelta(days=i)).isoformat() for i in range(days - 1, -1, -1)]
    per_day = {d: {"Low": 0, "Medium": 0, "High": 0} for d in day_keys}
    signs, types, sources = Counter(), Counter(), Counter()
    for r in rows:
        local_day = datetime.fromisoformat(r["timestamp"]).astimezone().date().isoformat()
        if local_day in per_day and r["risk_level"] in per_day[local_day]:
            per_day[local_day][r["risk_level"]] += 1
        types[r["payload_type"]] += 1
        sources[r["source"]] += 1
        for f in json.loads(r["findings"]):
            if f.get("points", 0) > 0:
                signs[_SIGN_NAMES.get(f["code"], f["title"])] += 1
    return {
        "per_day": [{"day": d, "label": date.fromisoformat(d).strftime("%d %b"), **per_day[d]} for d in day_keys],
        "top_signs": signs.most_common(8),
        "types": types.most_common(),
        "sources": sources.most_common(),
    }


# --- Admin accounts -----------------------------------------------------------

def admin_exists() -> bool:
    with _conn() as c:
        return c.execute("SELECT 1 FROM admins LIMIT 1").fetchone() is not None


def create_admin(username: str, password: str) -> None:
    pw_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())
    with _conn() as c:
        c.execute("INSERT INTO admins(username, password_hash) VALUES(?, ?)", (username, pw_hash))


def check_admin(username: str, password: str) -> bool:
    with _conn() as c:
        row = c.execute("SELECT password_hash FROM admins WHERE username=?", (username,)).fetchone()
    if not row:
        bcrypt.checkpw(b"dummy", bcrypt.hashpw(b"x", bcrypt.gensalt()))  # same timing either way
        return False
    return bcrypt.checkpw(password.encode("utf-8"), row["password_hash"])
