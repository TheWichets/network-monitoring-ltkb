from flask import Blueprint, jsonify, request, render_template
from netmon.database import db

import config

bp = Blueprint("web", __name__, template_folder="templates", static_folder="static")


def _limit(default, maximum):
    n = request.args.get("limit", default, type=int)
    return max(1, min(n, maximum))


@bp.get("/")
def dashboard():
    return render_template("dashboard.html")


@bp.get("/api/devices")
def api_devices():
    devices = db.get_devices()
    for dev in devices:
        ping = db.get_latest_ping(dev["id"])
        dev["latency_ms"] = ping["latency_ms"] if ping else None
    return jsonify(devices)


@bp.route("/api/devices/<int:device_id>/latency")
def api_latency(device_id):
    return jsonify(db.get_latency_history(device_id, _limit(100, 500)))


@bp.post("/api/events/<int:event_id>/ack")
def api_ack(event_id):
    if not db.acknowledge_event(event_id):
        return jsonify(error="not found"), 404
    return jsonify({"ok": True})


@bp.route("/api/devices/<int:device_id>/known", methods=["POST"])
def api_mark_known(device_id):
    # TODO: db.mark_device_known(device_id) -> {"ok": True}
    db.mark_device_known(device_id)
    return jsonify({"ok": True})


@bp.route("/api/traffic")
def api_traffic():
    iface = request.args.get("iface")
    limit = _limit(60, 720)
    rows = db.get_recent_traffic(iface, limit)
    for r in rows:
        r["send_rate"] = r["bytes_sent"] / config.TRAFFIC_INTERVAL
        r["receive_rate"] = r["bytes_received"] / config.TRAFFIC_INTERVAL
    return jsonify(rows)


@bp.route("/api/top-talkers")
def api_top_talkers():
    minutes = max(1, min(request.args.get("minutes", 60, type=int), 1440))
    return jsonify(db.get_top_talkers(minutes, _limit(10,50)))


@bp.route("/api/events")
def api_events():
    severity = request.args.get("severity")
    if severity not in (None, "info", "warning", "critical"):
        return jsonify(error="invalid severity"), 400
    unack = request.args.get("unack", "0").lower() in ("1", "true", "yes")
    return jsonify(db.get_recent_events(_limit(50, 200), severity, unacknowledged_only=unack))


@bp.route("/api/summary")
def api_summary():
    devices = db.get_devices()
    unacked = db.get_recent_events(limit=1000, unacknowledged_only=True)
    by_sev = {"info": 0, "warning": 0, "critical": 0}
    for e in unacked:
        by_sev[e["severity"]] = by_sev.get(e["severity"], 0) + 1
    return jsonify({
        "total_devices": len(devices),
        "online": sum(d["status"] == "up" for d in devices),
        "offline": sum(d["status"] == "down" for d in devices),
        "unknown_devices": sum(d["is_known"] == 0 for d in devices),
        "unacked_events": by_sev,
    })

@bp.get("/api/flows")
def api_flows():
    return jsonify(db.get_recent_flows(_limit(20, 200)))


@bp.get("/api/ports")
def api_ports():
    return jsonify(db.get_open_ports())