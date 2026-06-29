"""Flask alert dashboard with login-protected routes.

Routes:
    GET/POST /login        -- username/password login
    GET  /logout           -- clear session
    GET  /                 -- HTML dashboard (auth required)
    GET  /api/alerts       -- alerts as JSON (auth required)
    GET  /api/stats        -- severity counts (auth required)
    GET  /export/<fmt>     -- download report as json or csv (auth required)
"""
from functools import wraps

from flask import (
    Flask, render_template, request, jsonify, Response, abort,
    session, redirect, url_for, flash,
)

from config import (
    SECRET_KEY, DASHBOARD_USERNAME, DASHBOARD_PASSWORD,
)
from core.database import init_db, fetch_alerts, alert_stats
from reports.export import export_json, export_csv

SEVERITIES = ["Critical", "High", "Medium", "Low"]


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user"):
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def create_app():
    app = Flask(__name__)
    app.secret_key = SECRET_KEY
    init_db()

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            if username == DASHBOARD_USERNAME and password == DASHBOARD_PASSWORD:
                session["user"] = username
                dest = request.args.get("next") or url_for("dashboard")
                return redirect(dest)
            flash("Invalid username or password.")
        return render_template("login.html")

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/")
    @login_required
    def dashboard():
        severity = request.args.get("severity") or None
        host = request.args.get("host") or None
        alerts = fetch_alerts(severity=severity, host=host)
        stats = alert_stats()
        hosts = sorted({a["host"] for a in fetch_alerts() if a["host"]})
        return render_template(
            "dashboard.html",
            alerts=alerts,
            stats=stats,
            severities=SEVERITIES,
            hosts=hosts,
            active_severity=severity,
            active_host=host,
            user=session.get("user"),
        )

    @app.route("/api/alerts")
    @login_required
    def api_alerts():
        severity = request.args.get("severity") or None
        host = request.args.get("host") or None
        return jsonify(fetch_alerts(severity=severity, host=host))

    @app.route("/api/stats")
    @login_required
    def api_stats():
        return jsonify(alert_stats())

    @app.route("/export/<fmt>")
    @login_required
    def export(fmt):
        severity = request.args.get("severity") or None
        host = request.args.get("host") or None
        if fmt == "json":
            data = export_json(severity, host)
            return Response(
                data, mimetype="application/json",
                headers={"Content-Disposition": "attachment; filename=incident_report.json"},
            )
        if fmt == "csv":
            data = export_csv(severity, host)
            return Response(
                data, mimetype="text/csv",
                headers={"Content-Disposition": "attachment; filename=incident_report.csv"},
            )
        abort(404)

    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=5000, debug=True)
