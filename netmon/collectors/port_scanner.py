import errno
import socket
from concurrent.futures import ThreadPoolExecutor

import config                     # TODO: adjust if config.py lives elsewhere
from netmon.database import db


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
    except socket.timeout:
        return 'filtered'

def get_service(port, proto="tcp"):
    """TODO: socket.getservbyport, None on OSError"""
    try:

def scan_host(ip, ports=config.COMMON_PORTS):
    """-> [(port, proto, state, service), ...] for EVERY scanned port
    (exactly the tuple format db.save_port_scan expects)
    TODO: ThreadPoolExecutor.map over ports
    """

def diff_ports(old, results):
    """old: {port: state}; results: output of scan_host -> (opened, closed) sets
    closed only counts ports that were actually scanned this time
    """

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

def run_scan_cycle(ports=config.COMMON_PORTS):
    """TODO: for dev in db.get_devices(), skip status != 'up',
    try/except around each scan_device so one failure doesn't stop the cycle
    """