from flask import (
    Flask, render_template, abort,
    redirect, url_for, request
)

from log_analyzer import analyze_logs
from alert_manager import block_ip, read_blacklist

from pathlib import Path
from tempfile import TemporaryDirectory
from werkzeug.utils import secure_filename


main = Flask(
    __name__,
    template_folder="../templates",
    static_folder="../static",
    static_url_path="/static"
)

# Maximum upload size: 5 MB
main.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

alerts = []
current_file = None
ALLOWED_EXTENSIONS = {".log", ".txt"}


# Returns active alerts
def get_active_alerts():

    blacklist = read_blacklist()

    return [
        alert for alert in alerts
        if alert["ip"] not in blacklist
        and alert["status"] == "Open"
    ]


# Finds an alert by its ID
def find_alert(alert_id):

    for alert in alerts:
        if alert["id"] == alert_id:
            return alert

    abort(404)


# Dashboard
@main.route("/")
def home():

    return render_template(
        "index.html",
        alerts=get_active_alerts(),
        current_file=current_file
    )


# Upload logs
@main.route("/upload", methods=["POST"])
def upload_logs():

    global alerts, current_file

    uploaded_file = request.files.get("log_file")

    if not uploaded_file or not uploaded_file.filename:

        return render_template(
            "index.html",
            alerts=get_active_alerts(),
            current_file=current_file,
            error="Please select a log file."
        ), 400

    filename = secure_filename(uploaded_file.filename)

    if Path(filename).suffix.lower() not in ALLOWED_EXTENSIONS:

        return render_template(
            "index.html",
            alerts=get_active_alerts(),
            current_file=current_file,
            error="Only .log and .txt files are supported."
        ), 400

    try:

        with TemporaryDirectory() as temp_dir:

            file_path = Path(temp_dir) / filename

            uploaded_file.save(file_path)

            new_alerts = analyze_logs(file_path)

        alerts = new_alerts
        current_file = filename

    except (UnicodeError, ValueError, OSError):

        return render_template(
            "index.html",
            alerts=get_active_alerts(),
            current_file=current_file,
            error="Unable to process the selected log file."
        ), 400

    return redirect(url_for("home"))


# File too large
@main.errorhandler(413)
def file_too_large(error):

    return render_template(
        "index.html",
        alerts=get_active_alerts(),
        current_file=current_file,
        error="The file exceeds the 5 MB upload limit."
    ), 413


# Alert investigation
@main.route("/alert/<int:alert_id>")
def alert_details(alert_id):

    alert = find_alert(alert_id)

    return render_template(
        "alert_details.html",
        alert=alert
    )


# Block IP
@main.route("/alert/<int:alert_id>/block", methods=["POST"])
def block_alert_ip(alert_id):

    alert = find_alert(alert_id)

    ip = alert["ip"]

    block_ip(ip)

    for existing_alert in alerts:
        if existing_alert["ip"] == ip:
            existing_alert["status"] = "Blocked"

    return redirect(url_for("home"))


# Ignore alert
@main.route("/alert/<int:alert_id>/ignore", methods=["POST"])
def ignore_alert(alert_id):

    alert = find_alert(alert_id)

    if alert["status"] == "Open":
        alert["status"] = "Ignored"

    return redirect(url_for("home"))


if __name__ == "__main__":
    main.run(debug=True)