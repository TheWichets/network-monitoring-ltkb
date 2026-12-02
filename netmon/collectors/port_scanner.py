import errno
import socket
from concurrent.futures import ThreadPoolExecutor

import config                     # TODO: adjust if config.py lives elsewhere
from netmon.database import db
import logging

def scan_port(ip, port, timeout=config.PORT_SCAN_TIMEOUT):
    # Open / Closed / Filtered (no response or timeout)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            if result == 0:
                return 'open'
            elif result == errno.ECONNREFUSED:
                return 'closed'
            else:
                return 'filtered'
    except OSError:
        return 'filtered'

def get_service(port, proto="tcp"):
    """TODO: socket.getservbyport, None on OSError"""
    try:
        return socket.getservbyname(port, proto)
    except OSError:
        return None

def scan_host(ip, ports=config.COMMON_PORTS):
    """-> [(port, proto, state, service), ...] for EVERY scanned port
    (exactly the tuple format db.save_port_scan expects)
    TODO: ThreadPoolExecutor.map over ports
    """
    with ThreadPoolExecutor(max_workers=config.PORT_SCAN_WORKERS) as executor:
        results = list(executor.map(lambda port:
            (port, 'tcp', scan_port(ip, port), get_service(port)), ports))
    return results

def diff_ports(old, results):
    """old: {port: state}; results: output of scan_host -> (opened, closed) sets
    closed only counts ports that were actually scanned this time
    """
    new = {port: state for port, proto, state, service in results}
    old_open = {port for port, state in old.items() if state == 'open'}
    new_open = {port for port, state in new.items() if state == 'open'}
    scanned = set(port for port, proto, state, service in results)
    opened = new_open - old_open
    closed = (old_open & scanned) - new_open
    return (opened, closed)

def scan_device(dev, ports=config.COMMON_PORTS):
    """dev: a row dict from db.get_devices()
    TODO in order:
      1. old = db.get_last_scan(dev["id"])
      2. results = scan_host(dev["ip_address"], ports)
      3. old is None -> baseline (one 'info' event at most, or only SENSITIVE_PORTS)
         else diff_ports -> db.log_event("port_open" / "port_closed", severity, msg,
                                         device_id=dev["id"], src_ip=dev["ip_address"])
         note log_event order: (type_, severity, message, device_id, src_ip, dst_ip)
      4. db.save_port_scan(dev["id"], results)   # last, after the diff
    """
    old = db.get_last_scan(dev["id"])
    results = scan_host(dev["ip_address"], ports)
    if old is None:
        # baseline scan, log only SENSITIVE_PORTS
        for port, proto, state, service in results:
            if port in config.SENSITIVE_PORTS and state == 'open':
                db.log_event(
                    "port_open",
                    config.SENSITIVE_PORTS[port],
                    f"Port {port} ({service}) is open on device {dev['hostname']} ({dev['ip_address']})",
                    device_id = dev["id"],
                    src_ip = dev["ip_address"]
                )
    else:
        opened, closed = diff_ports(old, results)
        for port in opened:
            service = get_service(port)
            db.log_event(
                "port_open",
                config.SENSITIVE_PORTS.get(port, "warning"),
                f"Port {port} ({service}) is now open on device {dev['hostname']} ({dev['ip_address']})",
                device_id = dev["id"],
                src_ip = dev["ip_address"]
            )
        for port in closed:
            service = get_service(port)
            db.log_event(
                "port_closed",
                "info",
                f"Port {port} ({service}) is now closed on device {dev['hostname']} ({dev['ip_address']})",
                device_id = dev["id"],
                src_ip = dev["ip_address"]
            )
    db.save_port_scan(dev["id"], results)

def run_scan_cycle(ports=config.COMMON_PORTS):
    """TODO: for dev in db.get_devices(), skip status != 'up',
    try/except around each scan_device so one failure doesn't stop the cycle
    """
    for dev in db.get_devices():
        if dev["status"] != "up":
            continue
        try:
            scan_device(dev, ports)
        except Exception as e:
            try:
                db.log_event(
                    "port_scan_error",
                    "warning",
                    f"Error scanning device {dev['hostname']} ({dev['ip_address']}) : {e}",
                    device_id = dev["id"],
                    src_ip = dev["ip_address"]
                )
            except Exception as log_e:
                logging.exception(f"Error logging scan error for device {dev['hostname']} ({dev['ip_address']}): {log_e}")