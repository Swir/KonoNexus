"""Count only the two UDP directions of one authenticated Actions rendezvous."""
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time


class CounterError(Exception):
    """Contains only a fixed, public diagnostic code."""


# Closing the controller's private pipe stops this exact child once. Sending a
# signal to sudo, timeout and tcpdump together can interrupt the final counters.
CAPTURE = """
export LC_ALL=C
tcpdump "$@" </dev/null >/dev/null &
pid=$!
stop_capture() {
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid"
}
trap 'stop_capture; exit 124' TERM HUP
IFS= read -r -t 245 stop_request || true
stop_capture
"""


def publish(file, value):
    temporary = file.with_suffix(".tmp")
    temporary.write_text(json.dumps(value), encoding="utf-8")
    temporary.replace(file)


def read_counters(stream, stats):
    # Discard diagnostics. Never log addresses, filter text or packet contents.
    for line in stream:
        if "listening on " in line:
            stats["ready"] = True
        for key, label in (("packets", "captured"), ("drops", "dropped by kernel")):
            match = re.fullmatch(r"(\d+) packets? " + label, line.strip())
            if match:
                stats[key] = int(match[1])


def filters(directory, remote_file):
    own = json.loads((directory / "ready.json").read_text())
    remote = json.loads(remote_file.read_text())
    port = json.loads((directory / "local-socket.json").read_text())["udp_port"]
    ip = ipaddress.IPv4Address(remote["ipv4"])
    now = time.time_ns() // 1_000_000
    valid = (
        remote["schema"] == own["schema"] == "kononexus/cloud-pair-udp/v1"
        and remote["run_id"] == own["run_id"] == os.environ["GITHUB_RUN_ID"]
        and remote["run_attempt"] == own["run_attempt"] == os.environ["GITHUB_RUN_ATTEMPT"]
        and {own["role"], remote["role"]} == {"a", "b"} and own["role"] == os.environ["KN_PAIR_ROLE"]
        and remote["node_id"] != own["node_id"] and re.fullmatch(r"knp1[0-9a-f]{40}", remote["node_id"])
        and remote["marker"] != own["marker"] and re.fullmatch(r"[0-9a-f]{64}", remote["marker"])
        and remote["issued_at_ms"] <= now + 10_000 < remote["expires_at_ms"] + 10_000
        and remote["expires_at_ms"] - remote["issued_at_ms"] == 240_000 and now < own["expires_at_ms"]
        and ip.is_global and not ip.is_multicast and not ip.is_reserved
        and (remote["ipv4"], remote["udp_port"]) != (own["ipv4"], own["udp_port"])
        and all(type(p) is int and 0 < p <= 65535 for p in (port, remote["udp_port"]))
    )
    if not valid:
        raise CounterError("invalid-rendezvous")
    # A routing-table lookup selects one interface without sending any traffic.
    routes = json.loads(subprocess.check_output(
        ["ip", "-j", "-4", "route", "get", str(ip)], stderr=subprocess.DEVNULL, timeout=3))
    route, = routes
    local_ip = ipaddress.IPv4Address(route["prefsrc"])
    return route["dev"], {
        "out": f"ip and udp and src host {local_ip} and src port {port} and dst host {ip} and dst port {remote['udp_port']}",
        "in": f"ip and udp and src host {ip} and dst host {local_ip} and dst port {port}",
    }


def measure(directory, remote_file):
    device, expressions = filters(directory, remote_file)
    handles = []
    try:
        for direction, expression in expressions.items():
            stats = {}
            # One byte of snapshot precedes the IP headers. No pcap file is created.
            proc = subprocess.Popen(
                ["sudo", "-n", "timeout", "--kill-after=3s", "250s", "bash", "-c", CAPTURE, "kn-counter",
                 "-p", "-nn", "--immediate-mode", "-s", "1", "-i", device, "-Q", direction, expression],
                stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                text=True, errors="replace", env={**os.environ, "LC_ALL": "C"}, start_new_session=True)
            reader = threading.Thread(target=read_counters, args=(proc.stderr, stats), daemon=True)
            handles.append((direction, proc, reader, stats))
            reader.start()
        start = time.monotonic()
        armed = False
        while not (directory / "result.json").exists():
            if any(proc.poll() is not None for _, proc, _, _ in handles):
                raise CounterError("counter-exited-early")
            if not armed and all(stats.get("ready") for _, _, _, stats in handles):
                publish(directory / "counters-armed.json", True)
                armed = True
            if time.monotonic() - start > (245 if armed else 7):
                raise CounterError("counter-timeout")
            time.sleep(0.1)
        if not armed:
            raise CounterError("counter-not-armed")
    finally:
        for _, proc, _, _ in handles:
            proc.stdin.close()
        for _, proc, reader, _ in handles:
            proc.wait(timeout=7)
            reader.join(timeout=2)
    for direction, proc, reader, stats in handles:
        if proc.returncode or reader.is_alive() or "drops" not in stats or "packets" not in stats:
            raise CounterError(direction + "-missing-final-stats")
        if stats["drops"] != 0:
            raise CounterError(direction + "-kernel-drops")
    return {direction: stats["packets"] for direction, _, _, stats in handles}


if __name__ == "__main__":
    directory = Path(os.environ["KN_OUTPUT"])
    try:
        publish(directory / "wire-counts.json", measure(directory, Path(sys.argv[1])))
    except Exception as error:
        reason = str(error) if isinstance(error, CounterError) else "counter-process-error"
        publish(directory / "counter-failed.json", {"reason": reason})
        sys.exit(1)
