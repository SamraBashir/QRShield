"""Generate demonstration QR codes. Scan only within QR Shield 2.0."""
import base64
import html
import io
import sys
from pathlib import Path
import qrcode
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from qrshield.risk_scoring import assess

SAMPLES = [
    ("University URL", "https://au.edu.pk", "Official university URL"),
    ("Plain text", "Welcome to QR Shield 2.0", "Text only"),
    ("Open Wi-Fi", "WIFI:T:nopass;S:Demo Free WiFi;;", "Unprotected Wi-Fi"),
    ("Hidden destination", "https://www.hbl.com@203.0.113.9/login", "Documentation-only IP address"),
    ("Bank impersonation", "http://hbl-verify-login.example/verify", "Reserved example domain"),
    ("Locked Wi-Fi", "WIFI:T:WPA;S:Demo Home;P:example123;;", "Fictional network"),
    ("Suspicious download", "http://download-app.example/app.apk", "Reserved example domain"),
]
OUT = ROOT / "test_qr_codes"
def main():
    OUT.mkdir(exist_ok=True)
    cards = []
    for i, (name, payload, purpose) in enumerate(SAMPLES, 1):
        result = assess(payload, online=False)
        buf = io.BytesIO()
        qrcode.make(payload, box_size=10, border=4).save(buf, format="PNG")
        data = buf.getvalue()
        (OUT / f"{i:02d}_{name.lower().replace(' ', '_')}.png").write_bytes(data)
        img = base64.b64encode(data).decode()
        cards.append(f'<article><img src="data:image/png;base64,{img}" alt="{html.escape(name)}"><h2>{html.escape(name)}</h2><b>{result["risk_level"]} ({result["score"]}/100)</b><p>{html.escape(purpose)}</p></article>')
    (OUT / "test_qr_sheet.html").write_text(
        '<!DOCTYPE html><meta charset="utf-8"><title>QR Shield 2.0 test sheet</title>'
        '<style>body{font:16px system-ui;background:#eef3f8;color:#152941;padding:25px}main{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:16px}article{background:white;padding:16px;text-align:center;border-radius:12px}img{width:180px}h2{font-size:17px}</style>'
        '<h1>QR Shield 2.0 | Lab demo</h1><p>Scan these samples inside QR Shield. Do not follow suspicious links or connect to demo networks. Risk labels are calculated offline.</p><main>'
        + "".join(cards) + "</main>", encoding="utf-8")
    print(f"Created {len(SAMPLES)} QR images and test_qr_sheet.html.")

if __name__ == "__main__":
    main()
