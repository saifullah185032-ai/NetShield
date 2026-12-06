"""
Focused port and service scan of one specific host — unlike discovery (which
sweeps a subnet to find live hosts) this goes deep on a single, already-known
target with a custom port range. Same safety rails as discovery: the target
must be a single address in the private allowlist, and Nmap is only ever
started with an argument list built from validated values.
"""
import re
import threading

from app.common.nmap_runner import run_nmap_xml
from app.common.nmap_xml import parse_nmap_xml
from app.discovery.scanner import TargetNotAuthorizedError, validate_target_host  # noqa: F401 (re-exported)

_MAX_PORT_RANGE_SIZE = 5000  # "1-65535" with -sV is very slow; bound it explicitly
_PORT_SCAN_TIMEOUT_SECONDS = 20 * 60
_VALID_PORT_RANGE_PATTERN = re.compile(r"[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?)*")


class InvalidPortRangeError(Exception):
    pass


def validate_port_range(port_range: str) -> str:
    """Returns the cleaned port range. fullmatch (not match + '$') so a
    trailing newline or any other stray character is rejected."""
    text = (port_range or "").strip()
    if not _VALID_PORT_RANGE_PATTERN.fullmatch(text):
        raise InvalidPortRangeError(
            f"'{text}' is not a valid port range. Use a single port (80), a range (1-1000), "
            "or a comma-separated list (22,80,443)."
        )

    total = 0
    for segment in text.split(","):
        if "-" in segment:
            lo, hi = (int(x) for x in segment.split("-"))
            if lo > hi or lo < 1 or hi > 65535:
                raise InvalidPortRangeError(f"'{segment}' is not a valid port range (must be 1-65535, low to high).")
            total += hi - lo + 1
        else:
            port = int(segment)
            if port < 1 or port > 65535:
                raise InvalidPortRangeError(f"'{segment}' is not a valid port (must be 1-65535).")
            total += 1

    if total > _MAX_PORT_RANGE_SIZE:
        raise InvalidPortRangeError(
            f"Requested range covers {total} ports, which exceeds the {_MAX_PORT_RANGE_SIZE}-port limit for a "
            "single scan — narrow the range (e.g. 1-1000 instead of 1-65535)."
        )
    return text


def run_port_scan(target_ip: str, port_range: str, cancel_event: threading.Event | None = None, on_progress=None) -> dict:
    ip = validate_target_host(target_ip)
    ports = validate_port_range(port_range)

    # -sV with higher version-intensity than the quick discovery pass: this is
    # a deliberate, focused look at one host, worth spending more time per port.
    xml = run_nmap_xml(["-sV", "--version-intensity", "7", "-T3", "-n", "--max-retries", "2", "-v", "--stats-every", "5s", "-p", ports, ip],
                       cancel_event=cancel_event, timeout_seconds=_PORT_SCAN_TIMEOUT_SECONDS, on_progress=on_progress)
    hosts = [h for h in parse_nmap_xml(xml) if h["ip"] == ip]
    if not hosts:
        return {"targetIp": ip, "isUp": False, "ports": []}

    result_ports = [
        {k: p[k] for k in ("port", "protocol", "state", "service", "product", "version", "extraInfo", "cpes", "method")}
        for p in sorted(hosts[0]["ports"], key=lambda p: p["port"])
    ]
    return {"targetIp": ip, "isUp": True, "ports": result_ports}
