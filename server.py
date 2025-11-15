# server.py
from flask import Flask, request, send_file, abort, render_template_string, redirect, jsonify
from pathlib import Path
from datetime import datetime, timezone
import werkzeug, os, hmac, hashlib, time
from dotenv import load_dotenv
import requests

# ---------------------------------------------------------
# --- Setup ---
# ---------------------------------------------------------
load_dotenv()
SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")
SUPABASE_BUCKET = os.getenv("SUPABASE_BUCKET", "fridge_images")
SUPABASE_TIMEOUT = int(os.getenv("SUPABASE_TIMEOUT", "15"))

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10MB upload limit

UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(exist_ok=True)

# ---------------------------------------------------------
# --- Security Configuration ---
# ---------------------------------------------------------
SECRET_KEY = os.getenv("SECRET_KEY", "changeme").encode()
TIME_WINDOW = 60                       # allowable timestamp drift (sec)

def valid_signature(device_id: str, timestamp: str, signature: str, burst_id: str | None = None) -> bool:
    """Verify HMAC signature for upload requests"""
    try:
        ts = float(timestamp)
    except:
        return False
    if abs(time.time() - ts) > TIME_WINDOW:
        return False

    parts = [device_id, timestamp]
    if burst_id:
        parts.append(burst_id)
    msg = ":".join(parts).encode()
    expected = hmac.new(SECRET_KEY, msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)

# ---------------------------------------------------------
# --- HTML Index ---
# ---------------------------------------------------------
INDEX_HTML = """
<!doctype html>
<title>FridgeMate Uploads</title>
<h1>FridgeMate Server</h1>
<p><a href="/latest">See latest frame</a></p>
<ul>
{% for f in files %}
  <li><a href="/uploads/{{f.name}}">{{f.name}}</a>
    ({{'%0.1f KB' % (f.stat().st_size/1024)}})</li>
{% endfor %}
</ul>
"""

@app.get("/")
def index():
    files = sorted(UPLOAD_DIR.glob("*.jpg"), key=lambda p: p.stat().st_mtime, reverse=True)[:50]
    return render_template_string(INDEX_HTML, files=files)

# ---------------------------------------------------------
# --- Latest Image Redirect ---
# ---------------------------------------------------------
@app.get("/latest")
def latest():
    try:
        data = fetch_latest_image_record()
        if not data:
            abort(404, "No uploaded images yet.")
        latest_url = data[0]["image_url"]
        return redirect(latest_url)
    except Exception as e:
        print("Error fetching latest image:", e)
        abort(500, "Server error fetching latest image.")

# ---------------------------------------------------------
# --- Serve Local Uploads ---
# ---------------------------------------------------------
@app.get("/uploads/<path:fname>")
def get_file(fname):
    p = (UPLOAD_DIR / Path(fname).name)
    if not p.exists():
        abort(404)
    return send_file(p, mimetype="image/jpeg")

# ---------------------------------------------------------
# --- Secure Upload Endpoint ---
# ---------------------------------------------------------
@app.post("/upload")
def upload():
    # --- Verify signed request ---
    device_id = request.args.get("device")
    timestamp = request.args.get("ts")
    signature = request.args.get("sig")
    burst_id = request.args.get("burst")

    if not (device_id and timestamp and signature):
        abort(401, "missing signature params")

    if not valid_signature(device_id, timestamp, signature, burst_id):
        abort(403, "invalid or expired signature")

    # --- Save image ---
    f = request.files.get("file")
    if not f:
        return "no file", 400

    ts_str = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    safe = werkzeug.utils.secure_filename(f"frame_{device_id}_{ts_str}.jpg")
    out = UPLOAD_DIR / safe
    f.save(out)

    # --- Upload to Supabase ---
    try:
        storage_path = f"uploads/{safe}"
        with open(out, "rb") as img:
            upload_to_supabase_storage(storage_path, img.read())

        public_url = create_signed_url(storage_path, expires=3600)

        meta = {
            "image_url": public_url,
            "device_id": device_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "classification": None,
            "burst_id": burst_id,
        }
        insert_metadata_record(meta)
        print(f"[{device_id}] Uploaded {safe} to Supabase.")

    except Exception as e:
        print("Supabase upload failed:", e)

    # --- Delete local file ---
    try:
        out.unlink()
    except Exception as e:
        print("Cleanup failed:", e)

    return jsonify({"status": "ok", "device": device_id}), 200

# ---------------------------------------------------------
# --- Zip Downloader (optional) ---
# ---------------------------------------------------------
@app.get("/download_all")
def download_all():
    import io, zipfile
    mem = io.BytesIO()
    with zipfile.ZipFile(mem, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for f in sorted(UPLOAD_DIR.glob("*.jpg")):
            zf.write(f, arcname=f.name)
    mem.seek(0)
    return send_file(
        mem,
        as_attachment=True,
        download_name="fridgemate_uploads.zip",
        mimetype="application/zip",
    )

# ---------------------------------------------------------
# --- Run Server ---
# ---------------------------------------------------------
# ---------------------------------------------------------
# --- Supabase Helpers ---
# ---------------------------------------------------------
def supabase_request(method: str, relative_path: str, **kwargs):
    """
    Send an HTTP request to the Supabase instance using the service key.
    """
    if not (SUPABASE_URL and SUPABASE_KEY):
        raise RuntimeError("Supabase credentials are not configured.")

    url = f"{SUPABASE_URL.rstrip('/')}/{relative_path.lstrip('/')}"
    headers = kwargs.pop("headers", {})
    default_headers = {
        "apikey": SUPABASE_KEY,
        "Authorization": f"Bearer {SUPABASE_KEY}",
    }
    default_headers.update(headers)

    response = requests.request(
        method,
        url,
        headers=default_headers,
        timeout=SUPABASE_TIMEOUT,
        **kwargs,
    )
    response.raise_for_status()
    return response


def upload_to_supabase_storage(storage_path: str, data: bytes):
    headers = {"Content-Type": "image/jpeg"}
    params = {"upsert": "true"}
    supabase_request(
        "POST",
        f"storage/v1/object/{SUPABASE_BUCKET}/{storage_path}",
        headers=headers,
        params=params,
        data=data,
    )


def create_signed_url(storage_path: str, expires: int = 3600) -> str:
    headers = {"Content-Type": "application/json"}
    resp = supabase_request(
        "POST",
        f"storage/v1/object/sign/{SUPABASE_BUCKET}/{storage_path}",
        headers=headers,
        json={"expiresIn": expires},
    )
    payload = resp.json()
    return payload.get("signedURL")


def insert_metadata_record(meta: dict):
    headers = {
        "Content-Type": "application/json",
        "Prefer": "return=representation",
    }
    supabase_request(
        "POST",
        "rest/v1/food_images",
        headers=headers,
        json=meta,
    )


def fetch_latest_image_record():
    headers = {"Accept": "application/json"}
    params = {
        "select": "*",
        "order": "timestamp.desc",
        "limit": "1",
    }
    resp = supabase_request(
        "GET",
        "rest/v1/food_images",
        headers=headers,
        params=params,
    )
    return resp.json()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)