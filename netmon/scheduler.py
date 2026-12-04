# netmon/scheduler.py
import logging
import threading
import time

import config
from netmon.database import db
from netmon.collectors import port_scanner, traffic, sniffer, monitor
# from netmon.analysis import anomaly          # TODO: run_checks

_stop = threading.Event()
_threads = []


def _safe_call(name, fn):
    try:
        fn()
    except Exception:
        logging.exception("Fail to run periodic function (%s).", name)


def _run_periodic(name, fn, interval, run_first=True):
    """Vòng lặp của 1 job. TODO:
    - nếu run_first: gọi fn() ngay, không đợi hết interval
    - while not _stop.wait(interval): gọi fn()
    - try/except Exception quanh fn(), logging.exception(...), KHÔNG để thoát vòng lặp
    """
    if run_first:
        _safe_call(name, fn)
    while not _stop.wait(interval):
        _safe_call(name, fn)


def _run_sniffer():
    """sniffer.start() chạy tới khi stop() hoặc raise RuntimeError.
    TODO: bọc try/except; nếu chết thì log_event("sniffer_down", "critical", ...)
    (cân nhắc: có retry sau N giây hay không?)
    """
    try:
        sniffer.start()
    except Exception as e:
        logging.exception("Sniffer stopped unexpectedly")
        try:
            db.log_event(
                "sniffer_down",
                "critical",
                f"Sniffer stopped: {e}",
            )
        except Exception:
            logging.exception("Could not log sniffer_down event")


JOBS = [
    # (name, fn, interval_seconds, run_first)
    ("device_discovery", monitor.device_cycle, 60, True),
    ("ping", monitor.ping_cycle, 30, True),
    ("port_scan", port_scanner.run_scan_cycle, config.PORT_SCAN_INTERVAL, False),
    ("traffic", traffic.run_traffic_cycle, 5, True),
    # ("anomaly", anomaly.run_checks, 30),
    ("purge", db.purge_old_data, 3600, False)
]


def start():
    """Tạo daemon thread cho từng job + sniffer, rồi trả về ngay (không block),
    để run.py còn chạy Flask ở main thread. TODO:
    1. db.init_db()
    2. _stop.clear()
    3. for job in JOBS: threading.Thread(target=_run_periodic, args=..., daemon=True)
    4. thread cho _run_sniffer
    """
    if _threads:
        logging.warning("Scheduler already started")
        return
    db.init_db()
    _stop.clear()
    for job in  JOBS:
        t = threading.Thread(target=_run_periodic, args= job, name=job[0], daemon=True)
        t.start()
        _threads.append(t)
    sniffer_t = threading.Thread(target=_run_sniffer, name="sniffer", daemon=True)
    sniffer_t.start()
    _threads.append(sniffer_t)
        

def stop(timeout=15):
    """TODO: _stop.set(); sniffer.stop(); join các thread với timeout."""
    _stop.set()
    sniffer.stop()
    deadline = time.monotonic() + timeout
    for t in _threads:
        t.join(timeout=max(0, deadline - time.monotonic()))
        if t.is_alive():
            logging.warning("Thread $s did not stop in time", t.name)
    _threads.clear()