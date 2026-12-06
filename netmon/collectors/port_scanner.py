import errno
import socket
from concurrent.futures import ThreadPoolExecutor

import config                     # TODO: adjust if config.py lives elsewhere
from netmon.database import db
import logging

def scan_port(ip, port, timeout=config.PORT_SCAN_TIMEOUT, retries=1):
    # Open / Closed / Filtered (no response or timeout)
    for _ in range(retries + 1):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(timeout)
                result = s.connect_ex((ip, port))
        except OSError:
            result = -1
        if result == 0:
            return 'open'
        if result == errno.ECONNREFUSED:
            return 'closed'
    return 'filtered'


def get_service(port, proto="tcp"):
    """TODO: socket.getservbyport, None on OSError"""
    try:
        return socket.getservbyport(port, proto)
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
    closed = was open and is now explicitly refused (state == 'closed');
    a timeout ('filtered') is not treated as closed.
    """
    new = {port: state for port, proto, state, service in results}
    old_open = {port for port, state in old.items() if state == 'open'}
    new_open = {port for port, state in new.items() if state == 'open'}
    opened = {p for p in new_open if old.get(p) in (None, "closed")}
    closed = {p for p in old_open if new.get(p) == 'closed'}
    return (opened, closed)


def scan_device(dev, ports=config.COMMON_PORTS):
    """dev: a row dict from db.get_devices()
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