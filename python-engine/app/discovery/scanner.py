"""
Network discovery via Nmap. This module never builds a shell string from
user input: targets are validated and normalized first, and Nmap is started
with an argument list (see app/common/nmap_runner.py).
"""
import ipaddress
import re
import socket
import threading

from app.common.nmap_runner import run_nmap_xml
from app.common.nmap_xml import parse_nmap_xml

# Short timeout for the fallback reverse-DNS lookup — most home routers
# either answer almost instantly or not at all.
_HOSTNAME_LOOKUP_TIMEOUT_SECONDS = 1.5

_DISCOVERY_TIMEOUT_SECONDS = 20 * 60

# Hard safety rails, independent of the C# ScopeGuard: private/link-local
# space only, and never larger than a /16 (65,536 addresses) per job.
_ALLOWED_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
]
MIN_PREFIX_LENGTH = 16

# ASCII digits only: Python's \d also matches other scripts' digits (e.g.
# Arabic-Indic), which int() happily converts — we never want that to slip by.
_IPV4_OR_CIDR = re.compile(r"[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?")
_IPV4_ONLY = re.compile(r"[0-9]{1,3}(\.[0-9]{1,3}){3}")


class TargetNotAuthorizedError(Exception):
    pass


# Scan intensity is a fixed, reviewed menu: the caller picks a NAME, never supplies Nmap flags.
# -sV (service/version detection) is always on; intensity changes how hard Nmap tries to identify
# versions and how fast it sends probes. "standard" is what earlier versions always used.
# --host-timeout: one host that silently drops probes (a phone, a firewalled PC) can otherwise hold the whole scan for many minutes; it is skipped
# after this long. Thorough allows more time per host.
INTENSITY_ARGS = {
    "quick": ["--version-intensity", "2", "-T4", "--host-timeout", "60s"],
    "standard": ["-T3", "--host-timeout", "120s"],
    "thorough": ["--version-intensity", "9", "-T3", "--host-timeout", "300s"],
}
# -n: no Nmap reverse-DNS pass (a slow or unreachable DNS server, common with VPN adapters, stalled scans; hostnames are still looked up
# afterwards with a short timeout for hosts that are up). --max-retries 2 bounds retransmissions. -v and --stats-every 5s make Nmap print
# real progress and "Discovered open port" lines, which the engine reports to the app.
COMMON_ARGS = ["-n", "--max-retries", "2", "-v", "--stats-every", "5s"]
MAX_EXCLUSIONS = 50


def validate_intensity(value) -> str:
    name = "standard" if value in (None, "") else str(value).strip().lower()
    if name not in INTENSITY_ARGS:
        raise ValueError(f"Unknown scan intensity '{value}'. Use one of: {', '.join(INTENSITY_ARGS)}.")
    return name


def validate_exclusions(values) -> list[str]:
    """Hosts/ranges Nmap must skip (for example the gateway or a printer). Same strictness as scan targets:
    IPv4 address or CIDR inside the private space; returned normalized and de-duplicated."""
    if values in (None, ""):
        return []
    if isinstance(values, str) or not isinstance(values, (list, tuple)):
        raise ValueError("exclude must be a list of IPv4 addresses or CIDR ranges.")
    if len(values) > MAX_EXCLUSIONS:
        raise ValueError(f"At most {MAX_EXCLUSIONS} exclusions are allowed.")

    normalized: list[str] = []
    for item in values:
        text = str(item).strip()
        if not _IPV4_OR_CIDR.fullmatch(text):
            raise ValueError(f"Exclusion '{text}' is not a valid IPv4 address or CIDR range.")
        network = ipaddress.ip_network(text, strict=False)
        if not any(network.subnet_of(allowed) for allowed in _ALLOWED_NETWORKS):
            raise TargetNotAuthorizedError(f"Exclusion '{text}' is outside the allowed private address space.")
        if str(network) not in normalized:
            normalized.append(str(network))
    return normalized


def validate_target_range(target_range: str) -> ipaddress.IPv4Network:
    """Returns the normalized network. Accepts only IPv4 'a.b.c.d' or
    'a.b.c.d/nn' — netmask notation and IPv6 are refused with a clear message
    rather than being passed on to Nmap or failing with an internal error."""
    text = (target_range or "").strip()
    if not _IPV4_OR_CIDR.fullmatch(text):
        raise ValueError(
            f"'{text}' is not a valid IPv4 address or CIDR range (example: 192.168.1.0/24). "
            "IPv6 and netmask notation are not supported."
        )
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise ValueError(f"'{text}' is not a valid IPv4 address or CIDR range.") from exc

    if not any(network.subnet_of(allowed) for allowed in _ALLOWED_NETWORKS):
        raise TargetNotAuthorizedError(
            f"'{text}' is outside the allowed private address space. "
            "Public-internet scanning is not permitted by this engine."
        )
    if network.prefixlen < MIN_PREFIX_LENGTH:
        raise TargetNotAuthorizedError(
            f"'{text}' covers {network.num_addresses:,} addresses, which is more than one scan may cover "
            f"(largest allowed is a /{MIN_PREFIX_LENGTH}). Narrow the range, e.g. 192.168.1.0/24."
        )
    return network


def validate_target_host(target_ip: str) -> str:
    """A single IPv4 address (no CIDR) inside the allowed private space."""
    text = (target_ip or "").strip()
    if not _IPV4_ONLY.fullmatch(text):
        raise ValueError(f"'{text}' is not a valid single IPv4 address.")
    validate_target_range(f"{text}/32")
    return str(ipaddress.ip_address(text))


def _resolve_hostname_fallback(ip: str) -> str | None:
    """Nmap's own reverse-DNS result is empty for most home-router clients;
    many routers do answer a plain OS-level reverse lookup. Never raises."""
    original_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(_HOSTNAME_LOOKUP_TIMEOUT_SECONDS)
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except (socket.herror, socket.gaierror, socket.timeout, OSError):
        return None
    finally:
        socket.setdefaulttimeout(original_timeout)


def devices_from_hosts(hosts: list[dict], resolve_hostnames: bool = True) -> list[dict]:
    """Shapes parsed Nmap hosts into the discovery result contract
    (NetShield.Application.DTOs.DiscoveredDeviceDto). Hosts that are up but
    have no open ports are still returned — the C# side must keep them."""
    devices = []
    for host in hosts:
        open_ports, services, cpes, confirmed = [], {}, {}, {}
        for p in host["ports"]:
            if p["state"] != "open":
                continue
            open_ports.append(p["port"])
            services[p["port"]] = " ".join(x for x in (p["service"], p["product"], p["version"]) if x).strip()
            if p["cpes"]:
                cpes[p["port"]] = p["cpes"]
            if p.get("method"):
                confirmed[p["port"]] = p["method"] == "probed"

        hostname = host["hostnames"][0] if host["hostnames"] else None
        if hostname is None and resolve_hostnames:
            hostname = _resolve_hostname_fallback(host["ip"])

        devices.append({
            "ipAddress": host["ip"],
            "macAddress": host["mac"],
            "hostname": hostname,
            "manufacturer": host["vendor"],
            "openPorts": open_ports,
            "services": services,
            "cpes": cpes,  # extra field for the planned CPE-precise matching; older clients ignore it
            "serviceConfirmed": confirmed,  # port -> True when Nmap confirmed the service by probing, False when it only guessed
        })
    return devices


def build_discovery_args(network, intensity: str, exclusions: list[str]) -> list[str]:
    args = ["-sV", *INTENSITY_ARGS[intensity], *COMMON_ARGS]
    if exclusions:
        args += ["--exclude", ",".join(exclusions)]
    args.append(str(network))
    return args


def run_discovery(target_range: str, cancel_event: threading.Event | None = None,
                  intensity: str | None = None, exclude=None, on_progress=None) -> dict:
    """Host discovery + service/version scan of the validated range."""
    network = validate_target_range(target_range)
    level = validate_intensity(intensity)
    exclusions = validate_exclusions(exclude)

    # -sV: service/version detection; intensity from the fixed menu above. No -O or NSE scripts: those are
    # separate, explicitly authorized features.
    xml = run_nmap_xml(build_discovery_args(network, level, exclusions), cancel_event=cancel_event,
                       timeout_seconds=_DISCOVERY_TIMEOUT_SECONDS, on_progress=on_progress)
    return {"devices": devices_from_hosts(parse_nmap_xml(xml))}
