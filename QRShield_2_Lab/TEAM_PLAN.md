# QR Shield 2.0 | Lab team and demo

## Three-person group

| Student | Modules to understand and present | Main files |
|---|---|---|
| Mussab Muzaffar (2603620) | M3 risk scoring and optional threat intel, M5 reports and awareness, integration | risk_scoring.py, threat_intel.py, reports.py, app.py |
| Samra (249568) | M1 QR scanning, M6 interface and privacy, phone connection | qr_decoder.py, templates/, static/, app.py |
| Mahrosh Nasir (2603593) | M2 URL analysis, M4 history/dashboard and tamper detection | url_analyzer.py, brands.py, scan_log.py, app.py |

The six functional modules stay in the app. M4 phone connection is covered by Samra while Mahrosh covers history. All three review the shared integration and run the tests. These are assigned lab responsibilities, not a record of past code authorship.

## Suggested five-minute demonstration

1. **Samra (1.5 min):** launch the app, show the three-person team page, upload a QR image, explain decoded data and phone connection.
2. **Mahrosh (1.5 min):** use a synthetic suspicious URL; show the real destination in Link X-ray, examine History and explain the previous-hash/current-hash relationship.
3. **Mussab (2 min):** explain the 0–100 risk score (0–29 Low, 30–59 Medium, 60–100 High), PDF report, blocklist and basic safety tips; conclude with limitations.

Use the sample QR images only. Keep the app offline during the demo unless an internet-dependent feature is specifically being demonstrated.

## What all members should know

- Quishing: using QR codes to mislead someone into opening a fraudulent destination.
- QR decoding: extracting stored text from an image.
- URL analysis: inspecting components and warning signs without opening the target site.
- Scoring: summing weighted indicators and limiting the score to 100.
- SQLite: local storage for scan records and settings.
- SHA-256 chaining: linking each scan's digest to its previous record; unauthorized changes may break verification.
- CIA triad: masking helps confidentiality, hash checks help integrity, offline scanning helps availability.
