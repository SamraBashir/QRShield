"""M1 (Samra): QR Scanner and Decoder.

Reads QR codes from images (phone photo, upload, live camera frame), remembers WHERE
each QR code was found (to draw a box on the photo), and works out what kind of data
the QR code holds (link, Wi-Fi, SMS, phone, email, contact, location, text).
"""
import re
import time
from urllib.parse import parse_qs, unquote, urlsplit

import cv2
import numpy as np

try:  # pyzbar is optional: a second decoder for hard images
    from pyzbar import pyzbar  # type: ignore
except Exception:  # pragma: no cover
    pyzbar = None

_detector = cv2.QRCodeDetector()


def _read_bytes(data: bytes):
    arr = np.frombuffer(data, np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        raise ValueError("The file is not a readable image.")
    return img


def decode_image_bytes(data: bytes) -> list[str]:
    """Decode every QR code in an image file's bytes. Raises ValueError if not an image."""
    return decode_image(_read_bytes(data))


def scan_image_bytes(data: bytes) -> dict:
    """Decode and also return the details needed for the 'What the scanner saw' panel."""
    return decode_detailed(_read_bytes(data))


def _resize(img):
    h, w = img.shape[:2]
    longest = max(h, w)
    # Phone photos are often 4000px; the detector works better around 1000px.
    if longest > 1400:
        scale = 1200 / longest
        return cv2.resize(img, (int(w * scale), int(h * scale)), interpolation=cv2.INTER_AREA)
    if longest < 400:
        return cv2.resize(img, None, fx=2.5, fy=2.5, interpolation=cv2.INTER_CUBIC)
    return img


def _variants(base):
    """Versions of the image that help with blurry, dark or low-contrast photos (all the same size)."""
    yield "original", base
    gray = cv2.cvtColor(base, cv2.COLOR_BGR2GRAY)
    yield "grayscale", gray
    yield "contrast boost", cv2.equalizeHist(gray)
    blur = cv2.GaussianBlur(gray, (3, 3), 0)
    yield "black & white threshold", cv2.adaptiveThreshold(blur, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
                                                           cv2.THRESH_BINARY, 31, 5)
    yield "sharpened", cv2.filter2D(gray, -1, np.array([[0, -1, 0], [-1, 5, -1], [0, -1, 0]]))


def decode_detailed(img) -> dict:
    """Returns {"texts", "boxes" (4 corner points each), "image" (resized photo), "method", "ms"}."""
    start = time.perf_counter()
    base = _resize(img)
    tried = 0
    for name, variant in _variants(base):
        tried += 1
        texts, boxes = [], []
        try:
            ok, decoded, pts, _ = _detector.detectAndDecodeMulti(variant)
            if ok and pts is not None:
                for t, p in zip(decoded, pts):
                    if t and t not in texts:
                        texts.append(t)
                        boxes.append(p.reshape(-1, 2))
            if not texts:
                t, p, _ = _detector.detectAndDecode(variant)
                if t and p is not None:
                    texts, boxes = [t], [p.reshape(-1, 2)]
        except cv2.error:
            pass
        if not texts and pyzbar is not None:
            for c in pyzbar.decode(variant):
                t = c.data.decode("utf-8", "replace")
                if c.type == "QRCODE" and t not in texts:
                    texts.append(t)
                    boxes.append(np.array([(pt.x, pt.y) for pt in c.polygon], dtype=np.float32))
        if texts:
            return {"texts": texts, "boxes": boxes, "image": base, "method": name, "tries": tried,
                    "ms": round((time.perf_counter() - start) * 1000)}
    return {"texts": [], "boxes": [], "image": base, "method": None, "tries": tried,
            "ms": round((time.perf_counter() - start) * 1000)}


def decode_image(img) -> list[str]:
    """Return the decoded text of all QR codes found (empty list if none)."""
    return decode_detailed(img)["texts"]


def annotate(result: dict, max_side: int = 900) -> bytes:
    """Draw a green box around the QR code that was used (orange around any others). Returns JPEG bytes."""
    img = result["image"].copy()
    if img.ndim == 2:
        img = cv2.cvtColor(img, cv2.COLOR_GRAY2BGR)
    thickness = max(3, img.shape[1] // 200)
    for i, box in enumerate(result["boxes"]):
        color = (60, 200, 60) if i == 0 else (0, 140, 255)  # BGR: green, orange
        pts = box.astype(np.int32).reshape(-1, 1, 2)
        cv2.polylines(img, [pts], True, color, thickness, cv2.LINE_AA)
        x, y = pts[:, 0, 0].min(), pts[:, 0, 1].min()
        label = "QR code" if i == 0 else f"QR code {i + 1}"
        scale = max(0.6, img.shape[1] / 1100)
        (tw, th), _ = cv2.getTextSize(label, cv2.FONT_HERSHEY_SIMPLEX, scale, 2)
        y0 = max(int(y) - 8, th + 8)
        cv2.rectangle(img, (int(x), y0 - th - 8), (int(x) + tw + 10, y0 + 4), color, -1)
        cv2.putText(img, label, (int(x) + 5, y0 - 2), cv2.FONT_HERSHEY_SIMPLEX, scale, (255, 255, 255), 2, cv2.LINE_AA)
    h, w = img.shape[:2]
    if max(h, w) > max_side:
        s = max_side / max(h, w)
        img = cv2.resize(img, (int(w * s), int(h * s)), interpolation=cv2.INTER_AREA)
    ok, buf = cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, 82])
    return buf.tobytes() if ok else b""


# --- What kind of data is inside? ------------------------------------------------------

_URL_NO_SCHEME = re.compile(r"^(www\.)?[a-z0-9-]+(\.[a-z0-9-]+)+([/:?#].*)?$", re.I)


def _unescape(v: str) -> str:
    return re.sub(r"\\(.)", r"\1", v)


def _vcard_fields(t: str) -> dict:
    out = {}
    for line in t.replace("\r", "").split("\n"):
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        key = key.split(";")[0].upper()
        if key == "FN" or (key == "N" and "name" not in out):
            out["name"] = val.replace(";", " ").strip()
        elif key == "TEL" and "phone" not in out:
            out["phone"] = val.strip()
        elif key == "EMAIL" and "email" not in out:
            out["email"] = val.strip()
        elif key == "ORG":
            out["org"] = val.replace(";", " ").strip()
        elif key == "URL":
            out["url"] = val.strip()
    return out


def _mecard_fields(t: str) -> dict:
    fields = dict((k.upper(), _unescape(v)) for k, v in re.findall(r"([A-Z]+):((?:\\.|[^;])*);", t[7:], re.I))
    return {k2: fields[k1].replace(",", " ") for k1, k2 in
            (("N", "name"), ("TEL", "phone"), ("EMAIL", "email"), ("ORG", "org"), ("URL", "url")) if k1 in fields}


def classify_payload(text: str) -> dict:
    """Work out what kind of data a QR code holds.

    Returns {"type": ..., "content": original text, ...extra fields for the friendly card}.
    """
    t = text.strip()
    low = t.lower()

    if low.startswith("wifi:"):
        fields = dict(re.findall(r"([TSPH]):((?:\\.|[^;])*);", t[5:]))
        return {
            "type": "wifi",
            "content": t,
            "ssid": _unescape(fields.get("S", "")),
            "security": (fields.get("T") or "nopass").upper(),
            "has_password": bool(fields.get("P")),
            "hidden": fields.get("H", "").lower() == "true",
        }
    if low.startswith(("smsto:", "sms:")):
        parts = t.split(":", 2)
        number = parts[1] if len(parts) > 1 else ""
        message = parts[2] if len(parts) > 2 else ""
        if "?" in number:  # sms:+92300...?body=hello
            number, q = number.split("?", 1)
            message = message or parse_qs(q).get("body", [""])[0]
        return {"type": "sms", "content": t, "number": number, "message": message}
    if low.startswith("tel:"):
        return {"type": "phone", "content": t, "number": t[4:]}
    if low.startswith("mailto:"):
        p = urlsplit(t)
        q = parse_qs(p.query)
        return {"type": "email", "content": t, "to": unquote(p.path),
                "subject": q.get("subject", [""])[0], "body": q.get("body", [""])[0]}
    if low.startswith("matmsg:"):
        f = dict((k.upper(), v) for k, v in re.findall(r"([A-Z]+):((?:\\.|[^;])*);", t[7:], re.I))
        return {"type": "email", "content": t, "to": f.get("TO", ""), "subject": f.get("SUB", ""), "body": f.get("BODY", "")}
    if low.startswith("begin:vcard"):
        return {"type": "contact", "content": t, **_vcard_fields(t)}
    if low.startswith("mecard:"):
        return {"type": "contact", "content": t, **_mecard_fields(t)}
    if low.startswith("geo:"):
        coords = t[4:].split("?")[0].split(",")
        try:
            lat, lon = float(coords[0]), float(coords[1])
            return {"type": "location", "content": t, "lat": lat, "lon": lon}
        except (ValueError, IndexError):
            return {"type": "location", "content": t}
    if re.match(r"^[a-z][a-z0-9+.-]*://", low) or low.startswith(("javascript:", "data:", "vbscript:")):
        return {"type": "url", "content": t, "url": t}
    if " " not in t and _URL_NO_SCHEME.match(t):
        return {"type": "url", "content": t, "url": "https://" + t, "scheme_added": True}
    return {"type": "text", "content": t}
