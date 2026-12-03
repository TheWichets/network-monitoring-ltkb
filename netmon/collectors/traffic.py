# netmon/collectors/traffic.py
import re
import psutil
import logging
import time
from netmon.database import db
import config   # thêm TRAFFIC_INTERVAL = 10 (giây)

_prev = {}   # iface -> (bytes_sent, bytes_recv, pkts_sent, pkts_recv)

# 'lo', 'lo0' (Linux/macOS) hoặc 'Loopback Pseudo-Interface 1' (Windows).
# Dùng fullmatch để không loại nhầm tên như 'Local Area Connection'.
_LOOPBACK_RE = re.compile(r"lo\d*", re.IGNORECASE)


def is_loopback(iface: str) -> bool:
    return bool(_LOOPBACK_RE.fullmatch(iface)) or "loopback" in iface.lower()


def read_counters() -> dict:
    """-> {iface: (bytes_sent, bytes_recv, packets_sent, packets_recv)}
    Chỉ lấy 4 trường đầu để khớp với db.save_traffic_batch."""
    stats = psutil.net_if_stats()
    psutil_counters = psutil.net_io_counters(pernic=True)
    result = {}
    for iface, counters in psutil_counters.items():
        if is_loopback(iface):
            continue
        stat = stats.get(iface)
        if stat is None or not stat.isup:
            continue
        result[iface] = (counters.bytes_sent, counters.bytes_recv, counters.packets_sent, counters.packets_recv)
    return result


def collect_once() -> list[tuple]:
    """-> [(iface, d_bytes_sent, d_bytes_recv, d_pkts_sent, d_pkts_recv), ...]
    Lần đầu thấy một iface chỉ lưu baseline, không sinh dòng."""
    cur = read_counters()
    rows = []
    for iface, counters in cur.items():
        prev = _prev.get(iface)
        _prev[iface] = counters                # luôn cập nhật baseline (kể cả khi bỏ mẫu)
        if prev is None:
            continue
        delta = tuple(c - p for c, p in zip(counters, prev))
        if any(d < 0 for d in delta):          # reboot / card reset / driver reload
            continue
        rows.append((iface, *delta))

    # iface đã down/biến mất: xóa baseline cũ, tránh delta khổng lồ giả khi nó up lại
    for iface in list(_prev):
        if iface not in cur:
            del _prev[iface]
    return rows


def run_traffic_cycle():
    """Gọi định kỳ từ scheduler; lỗi không làm chết scheduler."""
    try:
        rows = collect_once()
        db.save_traffic_batch(rows)
    except Exception as e:
        print(f"Error saving traffic batch: {e}")

if __name__ == "__main__":
    # TODO test nhanh: gọi collect_once() vài lần, time.sleep(2) giữa các lần,
    # vừa chạy vừa tải file/mở video để thấy số nhảy
    for i in range(5):
        rows = collect_once()
        print(f"lần {i + 1}:", rows)
        if rows:
            assert all(len(r) == 5 for r in rows), "mỗi dòng phải có 5 phần tử"
        time.sleep(2)