# netmon/collectors/monitor.py
import logging

from netmon.database import db
from netmon.collectors import device_scanner
from netmon.collectors.ping_check import check_many

# TODO: đưa vào config.py
DOWN_THRESHOLD = 2          # số lần ping hỏng liên tiếp mới coi là down
_fail_count = {}            # device_id -> số lần hỏng liên tiếp


def device_cycle():
    """Discovery qua ARP.
    TODO:
    1. known_macs = {d["mac_address"] for d in db.get_devices()}   # lấy TRƯỚC khi upsert
    2. found = device_scanner.scan_devices()
    3. for dev in found: device_id, is_new = db.upsert_device(dev["ip"], dev["mac"], dev["hostname"])
    4. is_new -> db.log_event("new_device", "warning", msg, device_id=..., src_ip=dev["ip"])
       (xem lưu ý baseline bên dưới)
    5. (tuỳ chọn) nếu mac thuộc known_macs nhưng status trước đó là 'down' -> log "device_up"
    """
    found = device_scanner.scan_devices()
    for dev in found:
        try:
            device_id, is_new = db.upsert_device(
                dev["ip"], dev["mac"], dev["hostname"]
            )
            if is_new:
                db.log_event(
                    "new_device",
                    "info",
                    f"New device {dev['hostname'] or 'unknown'} ({dev['ip']}) detected",
                    device_id=device_id,
                    src_ip=dev["ip"],
                )
        except Exception:
            logging.exception("device_cycle lỗi với MAC %s", dev.get("mac"))
        


def ping_cycle():
    """Đo trạng thái + độ trễ.
    TODO:
    1. devices = db.get_devices()
    2. results = check_many([d["ip_address"] for d in devices])
       -> list cùng thứ tự với đầu vào; ghép lại bằng zip(devices, results)
    3. for dev, r in zip(devices, results): _apply_result(dev, r)
    """
    devices = db.get_devices()
    latest = {}
    for d in devices:
        key = (d["last_seen"] or "", d["id"])
        cur = latest.get(d["ip_address"])
        if cur is None or key > (cur["last_seen"] or "", cur["id"]):
            latest[d["ip_address"]] = d
    devices = list(latest.values()) 
    if not devices:
        return
    results = check_many([d["ip_address"] for d in devices])
    for dev, r in zip(devices, results):
        try:
            _apply_result(dev, r)
        except Exception:
            logging.exception("ping_cycle lỗi với %s", dev["ip_address"])
            

def _apply_result(dev, r):
    """TODO:
    - r["status"] == 'up': _fail_count[id] = 0; log_ping(id, 'up', r["avg_ms"])
    - 'down': _fail_count[id] += 1
        + chưa đủ DOWN_THRESHOLD: giữ nguyên status cũ (không log 'down' vội)
        + đủ ngưỡng: log_ping(id, 'down', None)
    - prev = giá trị log_ping trả về; sinh event khi CHUYỂN trạng thái:
        prev == 'up'   và status mới 'down' -> "device_down" (warning)
        prev == 'down' và status mới 'up'   -> "device_up"   (info)
        prev == 'unknown'                   -> không sinh event
    """
    dev_id = dev["id"]
    if r["status"] == 'up':
        _fail_count[dev_id] = 0
        prev = db.log_ping(
            device_id = dev_id,
            status="up",
            latency_ms=r["avg_ms"]
        )
    elif r["status"] == 'down':
        _fail_count[dev_id] = _fail_count.get(dev_id, 0) + 1
        if _fail_count[dev_id] < DOWN_THRESHOLD:
            return
        prev = db.log_ping(
            device_id=dev_id,
            status='down',
            latency_ms=None
        )
    if prev == 'up' and r["status"] == 'down':
        try:
            db.log_event(
                "device_down",
                "warning",
                message = f"Device {dev['hostname']} ({dev['ip_address']}) is down.",
                device_id=dev_id,
                src_ip=dev["ip_address"]
            )
        except Exception:
            logging.exception(f"Không sinh được event device_down")
    if prev == 'down' and r["status"] == 'up':
        try:
            db.log_event(
                "device_up",
                "info",
                message = f"Device {dev['hostname']} ({dev['ip_address']}) is up.",
                device_id=dev_id,
                src_ip=dev["ip_address"]
            )
        except Exception:
            logging.exception(f"Không sinh được event device_up")
    