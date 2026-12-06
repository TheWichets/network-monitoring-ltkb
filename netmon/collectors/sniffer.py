# netmon/collectors/sniffer.py
"""Bắt gói tin bằng Scapy, gom thành flow (bộ-5) và ghi vào bảng flows.
Cũng phát hiện ARP spoofing ngay lúc bắt gói (ARP không có port nên không thành flow).
Cần quyền admin/root (Windows: cài Npcap)."""

import logging
import threading
import time
from datetime import datetime, timezone

from scapy.all import AsyncSniffer, IP, TCP, UDP, ICMP, ARP

import config                     
from netmon.database import db

_flows = {}                       # key: (src_ip, src_port, dst_ip, dst_port, proto) -> dict
_lock = threading.Lock()          # callback của sniff và thread flush chạy song song
_arp_table = {}                   # ip -> mac đã thấy (phát hiện ARP spoofing)
_arp_alerted = {}                 # ip -> last alert time
_syn_counts = {}                  # (src_ip, dst_ip) -> number of SYN-without-ACK
_syn_since = time.time()          # start of current counting window
_stop = threading.Event()


def _now():
    return datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def _handle_packet(pkt):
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
    else:
        return
    now = _now()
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

        if proto == "TCP" and (int(l4.flags) & 0x12) == 0x02:
            k = (pkt[IP].src, pkt[IP].dst)
            _syn_counts[k] = _syn_counts.get(k, 0) + 1


def pop_syn_counts():
    """-> (counts_dict, elapsed_seconds). Resets the window."""
    global _syn_since
    with _lock:
        now = time.time()
        snapshot = dict(_syn_counts)
        elapsed = now - _syn_since
        _syn_counts.clear()
        _syn_since = now
    return (snapshot, elapsed)


def handle_packet(pkt):
    """Bắt gói tin, gom thành flow (bộ-5) và lưu vào _flows.
    Nếu là ARP reply, kiểm tra ARP spoofing ngay và log event.
    """
    try:
        _handle_packet(pkt)      # rename your current function body to this
    except Exception as e:
        logging.exception("handle_packet: %s", e)


def handle_arp(pkt):
    """Xử lý gói ARP reply, kiểm tra ARP spoofing và log event nếu phát hiện."""
    if pkt[ARP].op != 2:
        return
    ip, mac = pkt[ARP].psrc, pkt[ARP].hwsrc
    alert = None
    with _lock:
        old_mac = _arp_table.get(ip)
        if old_mac is None:
            _arp_table[ip] = mac
        elif old_mac != mac:
            _arp_table[ip] = mac
            if time.time() - _arp_alerted.get(ip, 0) > config.ALERT_COOLDOWN:
                _arp_alerted[ip] = time.time()
                alert = f"ARP spoofing detected: IP {ip} was {old_mac}, now {mac}"
    if alert:
        try:
            db.log_event(
                "arp_spoofing",
                "critical",
                alert,
                src_ip = ip
            )
        except Exception as e:
            logging.exception(f"Exception while logging ARP spoofing event: {e}")


def flush_flows(idle_timeout=None):
    """Đưa flow xuống DB."""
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
            last = datetime.strptime(end_ts, '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc).timestamp()
            if not idle_timeout or (now - last) > idle_timeout:
                rows.append((start_ts, end_ts, src_ip, src_port, dst_ip, dst_port, proto, flow["packets"], flow["bytes"]))
                del _flows[key]
    if rows:
        try:
            db.save_flows(rows)
        except Exception as e:
            logging.exception("Error saving flows: %s", e)


def _flush_loop(interval):
    # Flush flows định kỳ trong thread riêng, kiểm tra _stop để dừng
    while not _stop.wait(interval):
        try:
            flush_flows(idle_timeout=config.FLOW_IDLE_TIMEOUT)
        except Exception as e:
            logging.exception("Exception in _flush_loop: %s", e)


def start(iface=None):
    # Bắt sniffer trong thread riêng, flush flows định kỳ, kiểm tra sniffer còn sống, raise nếu chết
    _stop.clear()
    iface = iface or config.SNIFF_IFACE
    for d in sorted(db.get_devices(), key=lambda d: d["last_seen"] or ""):
        _arp_table[d["ip_address"]] = d["mac_address"]
    thread = threading.Thread(target=_flush_loop, args=(config.FLOW_FLUSH_INTERVAL,), daemon=True)
    thread.start()
    sniffer = AsyncSniffer(iface=iface, prn=handle_packet, store=False)
    sniffer.start()
    time.sleep(1)
    if not sniffer.thread.is_alive():
        _stop.set()
        raise RuntimeError(f"Sniffer thread not alive. Check interface '{iface}' and permissions (admin/root).")
    while not _stop.wait(2):
        if not sniffer.thread.is_alive():
            _stop.set()
            flush_flows()
            raise RuntimeError("Sniffer thread has stopped unexpectedly. Check interface and permissions.")
    try:
        sniffer.stop()
    except Exception:
        pass
    flush_flows()
    
    
def stop():
    """Báo start() dừng; start() sẽ dừng sniffer rồi flush lần cuối."""
    _stop.set()

if __name__ == "__main__":
    from scapy.all import Ether, Raw

    saved, events = [], []
    db.save_flows = lambda rows: saved.extend(rows) or len(rows)
    db.log_event = lambda *a, **kw: events.append((a, kw)) or 1

    def reset():
        _flows.clear(); _arp_table.clear(); saved.clear(); events.clear()

    def check(name, cond):
        print("PASS" if cond else "FAIL", "-", name)

    def run(name, fn):
        reset()
        print(f"\n== {name}")
        try:
            fn()
        except Exception as e:
            print("FAIL - exception:", repr(e))

    def t_directions():
        a = Ether()/IP(src="10.0.0.1", dst="10.0.0.2")/TCP(sport=5000, dport=80)
        b = Ether()/IP(src="10.0.0.2", dst="10.0.0.1")/TCP(sport=80, dport=5000)
        handle_packet(a); handle_packet(a); handle_packet(b)
        check("2 chiều = 2 flow", len(_flows) == 2)
        f = _flows[("10.0.0.1", 5000, "10.0.0.2", 80, "TCP")]
        check("packets == 2", f["packets"] == 2)
        check("bytes == 2*len(pkt)", f["bytes"] == 2 * len(a))

    def t_icmp():
        handle_packet(Ether()/IP(src="10.0.0.1", dst="10.0.0.2")/ICMP())
        check("ICMP: port None", ("10.0.0.1", None, "10.0.0.2", None, "ICMP") in _flows)

    def t_unknown_proto():
        handle_packet(Ether()/IP(src="10.0.0.1", dst="10.0.0.2", proto=47)/Raw(b"x"))
        check("proto lạ: không crash, không tạo flow", len(_flows) == 0)

    def t_arp():
        r1 = Ether()/ARP(op=2, psrc="10.0.0.1", hwsrc="aa:aa:aa:aa:aa:aa")
        r2 = Ether()/ARP(op=2, psrc="10.0.0.1", hwsrc="bb:bb:bb:bb:bb:bb")
        handle_packet(r1)
        check("lần đầu: chưa cảnh báo", len(events) == 0)
        handle_packet(r2)
        check("đổi MAC: có đúng 1 arp_spoofing",
              len(events) == 1 and events[0][0][0] == "arp_spoofing")

    def t_flush():
        handle_packet(Ether()/IP(src="10.0.0.1", dst="10.0.0.2")/UDP(sport=1, dport=53))
        flush_flows(idle_timeout=300)
        check("flow mới chưa idle: giữ lại", not saved and len(_flows) == 1)
        flush_flows()
        check("flush tất cả: _flows rỗng", len(saved) == 1 and not _flows)
        check("tuple đúng thứ tự save_flows",
              len(saved[0]) == 9 and saved[0][2:7] == ("10.0.0.1", 1, "10.0.0.2", 53, "UDP"))

    def t_idle():
        global _now
        real = _now
        _now = lambda: "2020-01-01 00:00:00"        # giả lập flow cũ
        try:
            handle_packet(Ether()/IP(src="1.1.1.1", dst="2.2.2.2")/UDP(sport=1, dport=2))
        finally:
            _now = real
        handle_packet(Ether()/IP(src="3.3.3.3", dst="4.4.4.4")/UDP(sport=1, dport=2))
        flush_flows(idle_timeout=300)
        check("chỉ flow cũ bị flush", len(saved) == 1 and saved[0][2] == "1.1.1.1" and len(_flows) == 1)

    for n, f in [("hai chiều + đếm", t_directions), ("ICMP", t_icmp),
                 ("proto lạ", t_unknown_proto), ("ARP spoofing", t_arp),
                 ("flush", t_flush), ("idle timeout", t_idle)]:
        run(n, f)