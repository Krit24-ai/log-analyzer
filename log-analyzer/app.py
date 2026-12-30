import os
import uuid
from flask import Flask, jsonify, redirect, render_template, request, url_for
from analyzer import analyze_logs

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB upload limit

ALLOWED_EXTENSIONS = {".log", ".txt", ".csv"}

# In-memory store for scan results (keyed by unique scan_id)
SCAN_RESULTS = {}


def is_allowed(filename):
    return any(filename.lower().endswith(ext) for ext in ALLOWED_EXTENSIONS)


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

    content = file.read().decode("utf-8", errors="ignore").splitlines()
    alerts = analyze_logs(content)

    scan_id = uuid.uuid4().hex[:10]
    SCAN_RESULTS[scan_id] = {
        "filename": file.filename,
        "total_lines": len(content),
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


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5001))
    app.run(host="0.0.0.0", port=port, debug=False)