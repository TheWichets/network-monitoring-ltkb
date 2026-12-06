# ping_check.py
"""Check whether a host is up/down and measure latency (RTT).
Uses the OS `ping` command (no admin rights needed), with a TCP-connect
fallback for hosts that block ICMP. Output feeds monitor.py -> db.log_ping()."""

from __future__ import annotations   # lets `float | None` work on Python 3.8+

import platform
import re
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor

SYSTEM = platform.system().lower()          # "windows" | "linux" | "darwin"
RTT_RE = re.compile(r"time\s*[=<]\s*([\d.]+)\s*ms", re.IGNORECASE)
TTL_RE = re.compile(r"ttl\s*=", re.IGNORECASE)

# Ports tried when ICMP is blocked. A refused connection still proves the host is alive.
TCP_FALLBACK_PORTS = (443, 80, 445, 22)


def _build_cmd(ip: str, timeout_ms: int) -> list[str]:
    if SYSTEM == "windows":                 # -w in ms
        return ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    if SYSTEM == "darwin":                  # macOS: -c is the count (-n would be "numeric"), -W in ms
        return ["ping", "-c", "1", "-W", str(timeout_ms), ip]
    # Linux: -W in seconds, minimum 1
    return ["ping", "-c", "1", "-W", str(max(1, round(timeout_ms / 1000))), ip]


def ping_once(ip: str, timeout_ms: int = 1000) -> float | None:
    """Send 1 ICMP echo. Return RTT in ms, or None on timeout/error."""
    cmd = _build_cmd(ip, timeout_ms)
    start = time.perf_counter()
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, errors="replace",
            timeout=timeout_ms / 1000 + 2,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None
    elapsed_ms = (time.perf_counter() - start) * 1000

    out = proc.stdout or ""
    # Windows returns exit code 0 even for "Destination host unreachable",
    # so also require TTL= (only present when the target itself replied).
    if proc.returncode != 0 or not TTL_RE.search(out):
        return None

    m = RTT_RE.search(out)
    if m:
        return float(m.group(1))
    # "time<1ms" or localized output: fall back to wall-clock time.
    # APPROXIMATE: includes process-spawn overhead (often 10-30 ms).
    return round(elapsed_ms, 2)


def tcp_probe(ip: str, ports=TCP_FALLBACK_PORTS, timeout: float = 1.0) -> float | None:
    """TCP-connect fallback for hosts that drop ICMP. Return RTT in ms or None."""
    for port in ports:
        start = time.perf_counter()
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                pass
        except ConnectionRefusedError:      # RST received -> host is alive
            pass
        except OSError:                     # timeout / unreachable -> try next port
            continue
        return round((time.perf_counter() - start) * 1000, 2)
    return None


def ping_host(ip: str, count: int = 3, timeout_ms: int = 1000,
              tcp_fallback: bool = True) -> dict:
    """Ping `count` times and summarize: status, avg/min/max, packet loss.

    Returned `status` is 'up' / 'down' (same vocabulary as the DB).
    `loss_pct` always refers to ICMP loss. `method` says how 'up' was proven.
    """
    count = max(1, count)                   # avoid division by zero
    rtts = []
    for _ in range(count):
        rtt = ping_once(ip, timeout_ms)
        if rtt is not None:
            rtts.append(rtt)

    received = len(rtts)
    loss_pct = round((count - received) / count * 100, 1)
    method = "icmp"

    # ICMP got nothing: maybe it is filtered. Try TCP before declaring down.
    if received == 0 and tcp_fallback:
        tcp_rtt = tcp_probe(ip, timeout=timeout_ms / 1000)
        if tcp_rtt is not None:
            rtts, method = [tcp_rtt], "tcp"

    alive = len(rtts) > 0
    return {
        "ip": ip,
        "status": "up" if alive else "down",   # <-- STATUS: 'up'/'down' only (replaces `online: bool`)
        "method": method if alive else None,   # "icmp" | "tcp" | None
        "avg_ms": round(sum(rtts) / len(rtts), 2) if rtts else None,
        "min_ms": min(rtts) if rtts else None,
        "max_ms": max(rtts) if rtts else None,
        "loss_pct": loss_pct,
        "checked_at": time.time(),
    }


def _safe_ping_host(ip: str, count: int, timeout_ms: int, tcp_fallback: bool) -> dict:
    """One bad host must not abort the whole batch."""
    try:
        return ping_host(ip, count, timeout_ms, tcp_fallback)
    except Exception:
        return {
            "ip": ip, "status": "down", "method": None,   # <-- STATUS
            "avg_ms": None, "min_ms": None, "max_ms": None,
            "loss_pct": 100.0, "checked_at": time.time(),
        }


def check_many(ips: list[str], count: int = 3, timeout_ms: int = 1000,
               workers: int = 50, tcp_fallback: bool = True) -> list[dict]:
    """Check many hosts in parallel (a /24 takes only a few seconds)."""
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(
            lambda ip: _safe_ping_host(ip, count, timeout_ms, tcp_fallback), ips))


if __name__ == "__main__":
    for ip in ("127.0.0.1", "8.8.8.8", "10.255.255.1"):
        print(ping_host(ip))