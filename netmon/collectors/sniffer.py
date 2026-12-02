# netmon/collectors/sniffer.py
"""Bắt gói tin bằng Scapy, gom thành flow (bộ-5) và ghi vào bảng flows.
Cũng phát hiện ARP spoofing ngay lúc bắt gói (ARP không có port nên không thành flow).
Cần quyền admin/root (Windows: cài Npcap)."""

import threading
import time
from datetime import datetime, timezone

from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP

import config                     
from netmon.database import db

_flows = {}                       # key: (src_ip, src_port, dst_ip, dst_port, proto) -> dict
_lock = threading.Lock()          # callback của sniff và thread flush chạy song song
_arp_table = {}                   # ip -> mac đã thấy (phát hiện ARP spoofing)
_stop = threading.Event()


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def handle_packet(pkt):
    """Callback cho sniff(prn=...). Phải nhanh, không ghi DB ở đây.
    TODO:
      - có ARP -> handle_arp(pkt); return
      - không có IP -> return
      - proto: TCP / UDP / ICMP (port = None nếu ICMP)
      - key = bộ-5 theo CHIỀU gói (A->B và B->A là 2 flow khác nhau,
        get_top_talkers group theo src_ip nên cần vậy)
      - with _lock: nếu key chưa có thì tạo {start_ts, end_ts, packets, bytes};
        sau đó packets += 1, bytes += len(pkt), end_ts = _now()
    """
    now = _now()
    if ARP in pkt:
        handle_arp(pkt)
        return
    if not IP in pkt:
        return
    if TCP in pkt:
        l4, proto = pkt[TCP], "TCP"
    elif UDP in pkt:
        l4, proto = pkt[UDP], "UDP"
    elif ICMP in pkt: 
        l4, proto = None, "ICMP"
    sport = l4.sport if l4 else None
    dport = l4.dport if l4 else None
    key = (
        pkt[IP].src,
        sport,
        pkt[IP].dst,
        dport,
        proto
    )
    with _lock:
        flow = _flows.get(key)
        if flow is None:
            flow = {
                "start_ts": now,
                "end_ts": now,
                "packets": 0,
                "bytes": 0
            }
            _flows[key] = flow
        flow["packets"] += 1
        flow["bytes"] += len(pkt)
        flow["end_ts"] = now


def handle_arp(pkt):
    """TODO: chỉ xét ARP reply (pkt[ARP].op == 2)
      - ip, mac = psrc, hwsrc
      - ip đã có trong _arp_table nhưng MAC khác -> db.log_event("arp_spoofing", "critical", msg, src_ip=ip)
      - lần đầu thấy -> lưu vào _arp_table
    Gợi ý: có thể nạp sẵn _arp_table từ db.get_devices() lúc start.
    """
    if pkt[ARP].op != 2:
        return
    ip, mac = pkt[ARP].psrc, pkt[ARP].hwsrc
    with _lock:
        old_mac = _arp_table.get(ip)
        if old_mac is not None and old_mac != mac:
            db.log_event(
                "arp_spoofing",
                "critical",
                f"ARP spoofing detected: IP {ip} was {old_mac}, now {mac}",
                src_ip = ip
            )


def flush_flows(idle_timeout=None):
    """Đưa flow xuống DB.
    TODO:
      - with _lock: lấy các flow idle > timeout (hoặc tất cả), xóa khỏi _flows
      - build list tuple đúng thứ tự db.save_flows mong đợi:
        (start_ts, end_ts, src_ip, src_port, dst_ip, dst_port, protocol, packets, bytes)
      - gọi db.save_flows(rows) NGOÀI lock (tránh giữ lock lúc ghi DB)
    """
    with _lock:
        now = time.time()
        rows = []
        for key, flow in list(_flows.items()):
            start_ts, end_ts, src_ip, src_port, dst_ip, dst_port, proto = (
                flow["start_ts"],
                flow["end_ts"],
                key[0],
                key[1],
                key[2],
                key[3],
                key[4]
            )
            if idle_timeout is None or (now - datetime.strftime(end_ts, '%Y-%m-%d %H:%M:%S').timestamp()) > idle_timeout:
                rows.append((start_ts, end_ts, src_ip, src_port, dst_ip, dst_port, proto, flow["packets"], flow["bytes"]))
                del _flows[key]
    if rows:
        db.save_flows(rows)
            

def _flush_loop(interval):
    """TODO: while not _stop.wait(interval): flush_flows(), try/except để thread không chết"""
    try:
        while not _stop.wait(interval):
            flush_flows(idle_timeout=config.FLOW_IDLE_TIMEOUT)
    except Exception as e:
        print(f"Exception in _flush_loop: {e}")

def start(iface=None):
    """TODO:
      - chạy _flush_loop trong thread daemon
      - sniff(iface=iface, prn=handle_packet, store=False, stop_filter=lambda p: _stop.is_set())
        (store=False rất quan trọng, nếu không RAM tăng mãi)
      - sniff() chặn luồng -> scheduler/run.py nên gọi start() trong một thread riêng
    """
    thread = threading.Thread(target=_flush_loop, args=(config.FLOW_FLUSH_INTERVAL,), daemon=True)
    thread.start()
    sniff(iface=iface, prn=handle_packet, store=False, stop_filter=lambda p: _stop.is_set())

def stop():
    """TODO: _stop.set(); flush_flows() lần cuối"""
    _stop.set()
    flush_flows(idle_timeout=0)

if __name__ == "__main__":
    # TODO: test nhanh: start() 30 giây rồi in db.get_top_talkers()
    pass