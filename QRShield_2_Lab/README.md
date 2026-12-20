# QR Shield 2.0
## Introduction to Cyber Security Lab | Air University, Islamabad

A QR code threat detection and URL security analyzer. The web app reads QR images or pasted text, checks warning signs and calculates a risk score before the user chooses whether to proceed.

### Lab team

| Member | Registration | Lab responsibilities |
|---|---|---|
| Mussab Muzaffar | 2603620 | Risk scoring, threat intelligence, reports, awareness and integration |
| Samra | 249568 | QR decoder, user interface, phone connection and privacy |
| Mahrosh Nasir | 2603593 | URL analysis, scan history, hash chain and dashboard |

The lab group adapts the shared QRShield implementation. These assignments describe current lab demonstration and maintenance responsibilities. Each member should verify and document their own actual contributions.

### First-time setup (Windows)

Install Python 3.12, extract the ZIP, open the extracted project folder in Terminal and run:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe app.py
```

Open http://localhost:5000 in your browser. Stop the app with Ctrl+C.
The starter command uses the offline checks for reliable classroom demonstrations. To enable optional DNS and RDAP checks and a configured Safe Browsing key, start with `app.py --online`.

### Demo

1. Scan `test_qr_codes/01_university_url.png` or paste the official university URL.
2. Scan `test_qr_codes/03_open_wi-fi.png` for a medium-risk example.
3. Scan `test_qr_codes/04_hidden_destination.png` for a high-risk example.
4. Review the dashboard and History. Download an incident PDF.
5. To demonstrate integrity using only these classroom sample scans, run `python tools/tamper_demo.py`, refresh History, then run `python tools/tamper_demo.py --undo`.

All three member responsibilities and the guided live demo are in TEAM_PLAN.md.
Use the app on localhost or a trusted private hotspot. Do not expose this classroom server publicly. Do not open suspicious QR destinations.

### Phone and optional features

- Phone: on the same private Wi-Fi/hotspot, use the connection QR on the laptop page. Photo upload works over HTTP.
- Live camera: start `app.py --https` on port 5443. HTTPS is for this local classroom demo and uses a self-signed certificate. Never bypass certificate warnings on unknown websites.
- Admin: create the local admin account from localhost. Admin can manage a blocklist, privacy settings and threat-intelligence feed downloads. Live feeds are optional and require internet connectivity. Offline, unavailable feeds are shown as unavailable.
- Low risk means no major indicators were found, not proof that a link is safe. Hash chains detect some unauthorized modifications; they are not an externally anchored forensic evidence system. Privacy mode reduces stored content, but this prototype is not a production privacy solution. Use fictional sample data.

### Files

| File/folder | Purpose |
|---|---|
| app.py | Flask web server and feature integration |
| qrshield/ | Six modules: QR, URL, scoring, logging, reporting and UI support |
| templates/ and static/ | HTML, CSS and JavaScript |
| data/ | Local blocklist; scan database, session key and optional feeds are created locally |
| test_qr_codes/ | Safe classroom demonstration images and printable test sheet |
| tests/ | Automated unit tests |
| tools/ | QR sample generator and controlled hash-chain demo |
| report/ | Lab report and evidence |

### Testing

```powershell
.venv\Scripts\python.exe -m unittest discover tests -v
```

The source ZIP excludes the previous team's proposal/report, private scan history, admin records, session key, cached threat feeds and virtual environment. No real credentials are needed. Install the requirements first.

### References

- Python documentation: https://docs.python.org/3/
- Flask documentation: https://flask.palletsprojects.com/
- OpenCV QRCodeDetector: https://docs.opencv.org/
- Original shared project implementation and QRShield module design; AI-assisted packaging, documentation and team-layout updates.
