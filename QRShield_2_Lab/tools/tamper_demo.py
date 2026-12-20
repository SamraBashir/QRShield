"""Demo for the viva: act as an attacker who edits the scan log directly in SQLite.

It changes one old record's risk level from High to Low (hiding evidence).
Refresh the History page afterwards: QRShield detects the broken hash chain.
Run:  python tools/tamper_demo.py          (tamper)
      python tools/tamper_demo.py --undo   (put the original value back)
"""
import sqlite3
import sys
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"
DB = DATA / "qrshield.db"
MARK = DATA / "tamper_demo.txt"


def main():
    con = sqlite3.connect(DB)
    if "--undo" in sys.argv:
        if not MARK.exists():
            print("Nothing to undo.")
            return
        scan_id = int(MARK.read_text())
        con.execute("UPDATE scans SET risk_level='High' WHERE id=?", (scan_id,))
        con.commit()
        MARK.unlink()
        print(f"Restored record #{scan_id}. Refresh History: the chain verifies again.")
        return
    row = con.execute("SELECT id, content FROM scans WHERE risk_level='High' ORDER BY id LIMIT 1").fetchone()
    if not row:
        print("No High-risk scan to tamper with. Scan a scam QR first.")
        return
    con.execute("UPDATE scans SET risk_level='Low' WHERE id=?", (row[0],))
    con.commit()
    MARK.write_text(str(row[0]))
    print(f"Attacker changed record #{row[0]} ({row[1][:50]}) from High to Low.")
    print("Now refresh the History page: tampering will be detected.")


if __name__ == "__main__":
    main()
