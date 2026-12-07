from flask import Blueprint, jsonify, request, render_template
from netmon.database import db

bp = Blueprint("web", __name__, template_folder="templates", static_folder="static")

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
    # TODO: iface = request.args.get("iface"); limit
    #       db.get_recent_traffic(iface, limit)
    #       Lưu ý: mỗi dòng là DELTA trong TRAFFIC_INTERVAL giây
    #       -> tốc độ = bytes / config.TRAFFIC_INTERVAL (tính ở đây hoặc ở JS)
    iface = request.args.get("iface")
    
    

@bp.route("/api/top-talkers")
def api_top_talkers():
    # TODO: db.get_top_talkers(minutes, limit)
    ...


@bp.route("/api/events")
def api_events():
    # TODO: đọc limit, severity, unack (bool) từ query string
    #       db.get_recent_events(limit, severity, unacknowledged_only=...)
    ...


@bp.route("/api/summary")
def api_summary():
    # TODO: gom số liệu cho các thẻ trên đầu dashboard:
    #       tổng thiết bị, số up/down, số thiết bị lạ (is_known == 0),
    #       số cảnh báo chưa ack theo severity
    ...