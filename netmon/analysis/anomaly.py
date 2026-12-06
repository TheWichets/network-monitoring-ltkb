# netmon/analysis/anomaly.py
"""Phân tích bất thường từ dữ liệu đã có trong DB (flows, traffic, devices).
ARP spoofing đã được sniffer.handle_arp xử lý ngay lúc bắt gói, không làm lại ở đây."""

import logging
import time
import statistics
import ipaddress
from collections import defaultdict

import config
from netmon.collectors import device_scanner, sniffer, traffic
from netmon.database import db

_last_alert = {}             # (type_, key) -> timestamp lần báo gần nhất


def _should_alert(type_, key, cooldown=None) -> bool:
    """TODO: dùng _last_alert + ALERT_COOLDOWN để chống spam event mỗi 30s.
    Trả True (và cập nhật timestamp) nếu được phép báo."""
    k =  (type_, key)
    now = time.time()
    cooldown = config.ALERT_COOLDOWN if cooldown is None else cooldown
    if k not in _last_alert or (now - _last_alert[k]) >= cooldown:
        _last_alert[k] = now
        return True
    return False


def _own_ips():
    ips = {"127.0.0.1"}
    try:
        for subnet in device_scanner.get_local_subnet():
            ips.add(subnet["ip"])
    except Exception:
        logging.exception("failed to read local IPs")
    return ips


def _lan_like():
    out = []
    for s in device_scanner.get_local_subnet():
        net = ipaddress.IPv4Network(s["cidr"])
        n = max(1, net.prefixlen // 8)          # /24 -> 3 octets, /16 -> 2
        out.append(".".join(str(net.network_address).split(".")[:n]) + ".%")
    return out


def check_unknown_devices():
    """TODO: devices có is_known == 0 và status == 'up'
    -> log_event("unknown_device", "warning", ...) (có cooldown).
    Lưu ý: new_device ở monitor.py đã báo 1 lần lúc phát hiện, nên đây là nhắc lại định kỳ,
    chọn cooldown dài (vd 1 giờ) để khỏi trùng lặp."""
    devs = db.get_devices()
    for dev in devs:
        if dev["is_known"] == 0 and dev["status"] == 'up':
            if _should_alert("unknown_device", dev['mac_address'], config.UNKNOWN_DEVICE_COOLDOWN):
                try:
                    db.log_event(
                        "unknown_device",
                        "warning",
                        message = f"Unknown device {dev['hostname']} (IP: {dev['ip_address']}, MAC: {dev['mac_address']})",
                        device_id = dev["id"],
                        src_ip = dev["ip_address"]
                    )
                except Exception:
                    logging.exception("fail logging unknown device into db.")


def check_scan_activity():
    """TODO: db.get_fanout_hosts(FANOUT_WINDOW_MIN, FANOUT_THRESHOLD)
    mỗi dòng có src_ip, dest_count, port_count:
      - dest_count lớn           -> network sweep
      - port_count >= PORTSCAN_PORT_THRESHOLD -> port scan
    -> log_event("port_scan_suspected", "warning"/"critical", msg, src_ip=...)
    Cân nhắc: loại trừ IP của chính máy chạy NetMon (port_scanner của bạn sẽ tự kích hoạt cảnh báo này!)."""
    own = _own_ips()
    try:
        rows_fanout_host = db.get_fanout_hosts(config.FANOUT_WINDOW_MIN, config.FANOUT_THRESHOLD, _lan_like(), config.EPHEMERAL_PORT_MIN)
        for r in rows_fanout_host:
            if r["src_ip"] in own:
                continue
            if _should_alert("network_sweep", r["src_ip"]):
                severity = "critical" if r["dest_count"] >= 3 * config.FANOUT_THRESHOLD else "warning"
                try:
                    db.log_event(
                        "network_sweep_suspected",
                        severity,
                        f"Network sweep suspected from {r['src_ip']}: "
                        f"{r['dest_count']} destinations in {config.FANOUT_WINDOW_MIN} minutes",
                        src_ip = r["src_ip"]
                    )
                except Exception:
                    logging.exception("failed to log network sweep")
    except Exception:
        logging.exception("failed to get fanout hosts")
    try:
        rows_portscan_hosts = db.get_portscan_hosts(config.FANOUT_WINDOW_MIN, config.PORTSCAN_PORT_THRESHOLD, config.EPHEMERAL_PORT_MIN)
        for r in rows_portscan_hosts:
            if r["src_ip"] in own:
                continue
            if _should_alert("port_scan", f"{r['src_ip']}->{r['dst_ip']}"):
                severity = "critical" if r["port_count"] >= 3 * config.PORTSCAN_PORT_THRESHOLD else "warning"
                try:
                    db.log_event(
                        "port_scan_suspected",
                        severity,
                        f"Port scan suspected from {r['src_ip']} against {r['dst_ip']}: "
                        f"{r['port_count']} ports in {config.FANOUT_WINDOW_MIN} minutes",
                        src_ip = r["src_ip"],
                        dst_ip = r["dst_ip"]
                    )
                except Exception:
                    logging.exception("failed to log port scan")
    except Exception:
        logging.exception("failed to get portscan hosts")


def check_syn_flood():
    """TODO: cần dữ liệu SYN. Hiện sniffer KHÔNG lưu tcp_flags vào flows, nên chưa làm được.
    Hướng: (a) sniffer đếm SYN-không-ACK theo src_ip/dst_ip trong cửa sổ ngắn rồi flush,
    hoặc (b) lưu cờ TCP vào flow. Chọn 1 trước khi viết hàm này."""
    try:
        counts, elapsed = sniffer.pop_syn_counts()
    except Exception:
        logging.exception("failed to read SYN counters")
        return
    if not counts or elapsed <= 0:
        return
    total = defaultdict(int) # dst_ip -> total SYNs
    sources = defaultdict(set) # dst_ip -> set of src_ips
    for (src, dst), n in counts.items():
        total[dst] += n
        sources[dst].add(src)

    for dst, n in total.items():
        rate = n / elapsed
        if rate >= config.SYN_RATE_THRESHOLD and _should_alert("syn_flood", dst):
            try:
                db.log_event(
                    "syn_flood_suspected",
                    "critical",
                    f"SYN flood suspected towards {dst}: "
                    f"{rate:.0f} SYN/s from {len(sources[dst])} source(s)",
                    dst_ip=dst,
                )
            except Exception:
                logging.exception("failed to log syn_flood for %s", dst)
                

def check_traffic_spike():
    """TODO: với mỗi iface, db.get_recent_traffic(iface, limit=N)
    - baseline = trung bình N mẫu trước (bỏ mẫu cuối)
    - mẫu cuối > SPIKE_FACTOR * baseline và > SPIKE_MIN_BYTES
      -> log_event("traffic_spike", "warning", ...)
    Lưu ý: mỗi dòng traffic là DELTA mỗi 5 giây, nên so cùng đơn vị."""
    try:
        ifaces = traffic.read_counters().keys()
    except Exception:
        logging.exception("failed to read interfaces list")
        return
    for iface in ifaces:
        try:
            samples = db.get_recent_traffic(iface, limit=60)
        except Exception:
            logging.exception("failed to get recent traffic")
            continue
        WINDOW = 6
        if len(samples) < 20 + WINDOW:
            continue
        totals = [s['bytes_sent'] + s['bytes_received'] for s in samples] 
        baseline = statistics.mean(totals[:-WINDOW])
        current = max(totals[-WINDOW:])
        
        if current > config.SPIKE_FACTOR * baseline and current > config.SPIKE_MIN_BYTES:
            if _should_alert("traffic_spike", iface):
                try:
                    db.log_event(
                        "traffic_spike",
                        "warning",
                        f"Traffic spike on {iface}: "
                        f"{current / config.TRAFFIC_INTERVAL / 1024:.0f} KB/s"
                        f"(baseline {baseline / config.TRAFFIC_INTERVAL / 1024:.0f} KB/s)"
                    )
                except Exception:
                    logging.exception("failed to log traffic_spike for %s", iface)
                    

def run_checks():
    """Entry point cho scheduler. Mỗi check bọc try/except riêng
    để một check lỗi không làm hỏng các check còn lại."""
    for check in (check_unknown_devices, check_scan_activity,
                  check_traffic_spike, check_syn_flood):          # thêm check_syn_flood sau
        try:
            check()
        except Exception:
            logging.exception("anomaly check %s failed", check.__name__)