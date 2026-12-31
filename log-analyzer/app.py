import os
import uuid
from collections import OrderedDict
from flask import Flask, jsonify, redirect, render_template, request, url_for
from analyzer import analyze_logs

app = Flask(__name__)

# Server-side hard cap (in MB).
# Defaults to 1024 MB (1 GB) for local testing.
# On Render / public hosting, set environment variable MAX_UPLOAD_MB=10 or 50.
MAX_UPLOAD_MB = int(os.environ.get("MAX_UPLOAD_MB", 1024))
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_MB * 1024 * 1024

ALLOWED_EXTENSIONS = {".log", ".txt", ".csv"}
MAX_STORED_SCANS = 20
SCAN_RESULTS = OrderedDict()


def is_allowed(filename):
    return any(filename.lower().endswith(ext) for ext in ALLOWED_EXTENSIONS)


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self';"
    )
    return response


@app.errorhandler(413)
def file_too_large(e):
    return jsonify({"error": f"File exceeds the {MAX_UPLOAD_MB} MB server limit."}), 413


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    if "logfile" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files["logfile"]
    if not file.filename:
        return jsonify({"error": "Empty filename"}), 400

    if not is_allowed(file.filename):
        return jsonify({"error": "Only .log, .txt, and .csv files are supported"}), 400

    # Enforce user-selected file size limit (never exceeding server hard cap)
    try:
        requested_mb = int(request.form.get("max_size_mb", MAX_UPLOAD_MB))
    except ValueError:
        requested_mb = 10
    effective_mb = max(1, min(requested_mb, MAX_UPLOAD_MB))

    if request.content_length and request.content_length > effective_mb * 1024 * 1024:
        return jsonify({
            "error": f"File exceeds the selected {effective_mb} MB limit."
        }), 413

    # Stream line-by-line (compatible with Python 3.9 SpooledTemporaryFile)
    line_stream = (raw.decode("utf-8", errors="ignore") for raw in file.stream)
    alerts, total_lines = analyze_logs(line_stream)

    scan_id = uuid.uuid4().hex[:12]

    # Keep only the most recent scans in memory (FIFO cleanup)
    if len(SCAN_RESULTS) >= MAX_STORED_SCANS:
        SCAN_RESULTS.popitem(last=False)

    SCAN_RESULTS[scan_id] = {
        "filename": file.filename,
        "total_lines": total_lines,
        "alerts": alerts,
    }

    return jsonify({
        "redirect_url": url_for("results", scan_id=scan_id)
    })


@app.route("/results/<scan_id>")
def results(scan_id):
    data = SCAN_RESULTS.get(scan_id)
    if not data:
        return redirect(url_for("index"))
    return render_template("results.html", scan_id=scan_id, data=data)


@app.route("/event/<scan_id>/<int:alert_id>")
def event_detail(scan_id, alert_id):
    data = SCAN_RESULTS.get(scan_id)
    if not data:
        return redirect(url_for("index"))
    if alert_id < 0 or alert_id >= len(data["alerts"]):
        return redirect(url_for("results", scan_id=scan_id))
    alert = data["alerts"][alert_id]
    return render_template(
        "event_detail.html",
        scan_id=scan_id,
        filename=data["filename"],
        alert=alert,
    )


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5001))
    app.run(host="0.0.0.0", port=port, debug=False)