"""M5: Reports and Awareness.

PDF incident reports (single scan) and history reports, plus safety tips.
"""
from datetime import datetime

from fpdf import FPDF

TIPS = [
    ("Check before you scan", "Look for stickers placed over the original QR code on posters, parking meters and restaurant tables."),
    ("Read the link first", "Your phone shows the link before opening it. Check the domain name carefully: paypa1.com is not paypal.com."),
    ("Be careful with shortened links", "bit.ly and similar links hide the real website. Use a scanner like QRShield to check them."),
    ("Never enter passwords or OTPs after a scan", "Banks, Easypaisa, JazzCash and NADRA will never ask for your PIN or OTP through a QR code."),
    ("Don't install apps from QR codes", "A QR code that downloads an .apk file can install malware. Use the official app store only."),
    ("Avoid unknown free Wi-Fi QR codes", "Open networks let attackers see your traffic. Use mobile data for banking."),
    ("Urgency is a red flag", "'Your account will be blocked', 'Claim your prize now' and 'Pay the fine today' are classic pressure tricks."),
    ("Report it", "In Pakistan, QR scams are crimes under PECA 2016 (e.g. electronic fraud and forgery). "
                  "Report to the National Cyber Crime Investigation Agency (NCCIA) and to your bank immediately."),
]

COLORS = {"Low": (22, 163, 74), "Medium": (217, 119, 6), "High": (220, 38, 38)}


def _s(text) -> str:
    """Core PDF fonts only support Latin-1."""
    return str(text).replace("…", "...").replace("—", "-").replace("’", "'").encode("latin-1", "replace").decode("latin-1")


class _PDF(FPDF):
    def header(self):
        self.set_font("Helvetica", "B", 14)
        self.set_text_color(30, 58, 110)
        self.cell(0, 8, "QRShield - QR Code Threat Detection", new_x="LMARGIN", new_y="NEXT")
        self.set_font("Helvetica", "", 9)
        self.set_text_color(100, 100, 100)
        self.cell(0, 5, _s(f"Generated {datetime.now():%Y-%m-%d %H:%M}  |  Intro to Cyber Security, Air University"),
                  new_x="LMARGIN", new_y="NEXT")
        self.ln(3)
        self.set_text_color(0, 0, 0)

    def footer(self):
        self.set_y(-12)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(120, 120, 120)
        self.cell(0, 8, f"Page {self.page_no()}", align="C")

    def kv(self, key, value):
        self.set_font("Helvetica", "B", 10)
        self.cell(40, 6, _s(key))
        self.set_font("Helvetica", "", 10)
        self.multi_cell(0, 6, _s(value), new_x="LMARGIN", new_y="NEXT")


def _chain_line(chain: dict) -> str:
    if chain["ok"]:
        return f"VERIFIED - all {chain['count']} records match their SHA-256 hash chain."
    return f"TAMPERING DETECTED at record #{chain['broken_at']}: {chain['reason']}"


def scan_report_pdf(scan: dict, chain: dict) -> bytes:
    pdf = _PDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, _s(f"Scan Incident Report #{scan['id']}"), new_x="LMARGIN", new_y="NEXT")

    r, g, b = COLORS.get(scan["risk_level"], (80, 80, 80))
    pdf.set_fill_color(r, g, b)
    pdf.set_text_color(255, 255, 255)
    pdf.set_font("Helvetica", "B", 13)
    pdf.cell(0, 10, _s(f"  Risk: {scan['risk_level'].upper()}   (score {scan['score']}/100)"),
             fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.set_text_color(0, 0, 0)
    pdf.ln(3)

    pdf.kv("Time (UTC)", scan["timestamp"])
    pdf.kv("Source", scan["source"])
    pdf.kv("Data type", scan["payload_type"])
    pdf.kv("Content", scan["content"])
    pdf.kv("Content SHA-256", scan["content_sha256"])
    pdf.kv("Record hash", scan["record_hash"])
    pdf.kv("Previous hash", scan["prev_hash"])
    pdf.kv("Log integrity", _chain_line(chain))
    pdf.ln(3)

    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Findings", new_x="LMARGIN", new_y="NEXT")
    for f in scan["findings"]:
        sign = f"+{f['points']}" if f["points"] > 0 else str(f["points"])
        pdf.set_font("Helvetica", "B", 10)
        pdf.multi_cell(0, 6, _s(f"[{f['kind'].upper()}] {f['title']} ({sign})"), new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 9)
        pdf.multi_cell(0, 5, _s(f["detail"]), new_x="LMARGIN", new_y="NEXT")
        pdf.ln(1)

    if scan.get("intel"):
        pdf.ln(2)
        pdf.set_font("Helvetica", "B", 12)
        pdf.cell(0, 8, "Threat intelligence", new_x="LMARGIN", new_y="NEXT")
        for r in scan["intel"]:
            pdf.set_font("Helvetica", "B", 9)
            pdf.cell(45, 5, _s(r["tool"]))
            pdf.cell(25, 5, _s(r["status"].upper()))
            pdf.set_font("Helvetica", "", 9)
            pdf.multi_cell(0, 5, _s(r["detail"]), new_x="LMARGIN", new_y="NEXT")

    pdf.ln(2)
    pdf.set_font("Helvetica", "B", 12)
    pdf.cell(0, 8, "Recommended action", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    action = {
        "High": "Do not open the link. If details were entered, change passwords, contact your bank, "
                "and report the incident to NCCIA under PECA 2016. Keep this report as evidence.",
        "Medium": "Only continue if you trust the source of the QR code. Do not enter passwords or payment details.",
        "Low": "No major warning signs. Still confirm this is the website you expected before logging in.",
    }[scan["risk_level"]]
    pdf.multi_cell(0, 6, _s(action), new_x="LMARGIN", new_y="NEXT")
    return bytes(pdf.output())


def history_report_pdf(scans: list[dict], stats: dict, chain: dict) -> bytes:
    pdf = _PDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 16)
    pdf.cell(0, 10, "Scan History Report", new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.cell(0, 6, _s(f"Total scans: {stats['total']}   High: {stats['High']}   "
                      f"Medium: {stats['Medium']}   Low: {stats['Low']}"), new_x="LMARGIN", new_y="NEXT")
    pdf.multi_cell(0, 6, _s("Log integrity: " + _chain_line(chain)), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(3)

    widths = (12, 38, 18, 18, 104)
    pdf.set_font("Helvetica", "B", 9)
    pdf.set_fill_color(30, 58, 110)
    pdf.set_text_color(255, 255, 255)
    for w, h in zip(widths, ("#", "Time (UTC)", "Type", "Risk", "Content")):
        pdf.cell(w, 7, h, border=1, fill=True)
    pdf.ln()
    pdf.set_text_color(0, 0, 0)
    pdf.set_font("Helvetica", "", 8)
    for s in scans:
        content = s["content"] if len(s["content"]) <= 70 else s["content"][:67] + "..."
        row = (str(s["id"]), s["timestamp"].replace("T", " ")[:19], s["payload_type"],
               f"{s['risk_level']} {s['score']}", content)
        for w, v in zip(widths, row):
            pdf.cell(w, 6, _s(v), border=1)
        pdf.ln()
    return bytes(pdf.output())
