"""
Traffic analysis via TShark (Wireshark's CLI capture tool). This module
only ever extracts packet METADATA (timestamp, addresses, protocol name,
length, DNS query name) via `-T fields` — it never captures or parses
packet payloads, so passwords, session tokens, and message content are
never collected, per the spec requirement for this module.

Requires TShark installed (part of Wireshark) and, on Windows, Npcap with
capture permissions (typically needs the app run as Administrator).
"""
import os
import shutil
import subprocess
from datetime import datetime, timezone

# Hard bounds: a capture can never run unbounded or absurdly long, whatever
# the caller requests.
_MIN_DURATION_SECONDS = 5
_MAX_DURATION_SECONDS = 120

# Packet list is capped — a 120s capture on a busy network can easily be
# tens of thousands of packets, and the point of this list is to let someone
# browse individual packets, not to be a full capture dump. The aggregated
# protocol/talker/DNS summaries above already cover the full capture.
_MAX_PACKETS_LISTED = 1000

# tshark's _ws.col.Protocol names these in various cases/forms depending on
# dissector; compared case-insensitively below.
_UNENCRYPTED_PROTOCOLS = {"http", "ftp", "ftp-data", "telnet", "smtp", "pop", "imap"}


class InterfaceNotFoundError(Exception):
    pass


class TSharkNotFoundError(Exception):
    pass


def find_tshark() -> str:
    """TShark on PATH, else the default Wireshark install folder (the installer does not always add it to PATH).
    Returns the bare name when nothing is found, so the caller's FileNotFoundError handling still gives the clear message."""
    found = shutil.which("tshark")
    if found:
        return found
    for env_name in ("ProgramFiles", "ProgramFiles(x86)"):
        base = os.environ.get(env_name)
        if base:
            candidate = os.path.join(base, "Wireshark", "tshark.exe")
            if os.path.isfile(candidate):
                return candidate
    return "tshark"


def list_interfaces() -> list[dict]:
    """Returns the capture interfaces TShark currently sees, in its own
    numbering — the C# side lets the user pick one of these exactly rather
    than guessing a device identifier independently, since Windows'
    friendly adapter names (from .NET) don't reliably match the Npcap
    device strings TShark expects."""
    try:
        result = subprocess.run([find_tshark(), "-D"], capture_output=True, text=True, timeout=10)
    except FileNotFoundError as exc:
        raise TSharkNotFoundError(
            "tshark was not found. Install Wireshark (which includes TShark) from "
            "wireshark.org and ensure it's on PATH."
        ) from exc

    interfaces = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line or "." not in line:
            continue
        idx, rest = line.split(".", 1)
        rest = rest.strip()
        if rest.endswith(")") and "(" in rest:
            device, desc = rest.rsplit("(", 1)
            device, desc = device.strip(), desc.rstrip(")").strip()
        else:
            device, desc = rest, ""
        interfaces.append({"index": idx.strip(), "device": device, "description": desc})
    return interfaces


def run_traffic_capture(interface_index: str, duration_seconds: int = 20) -> dict:
    valid_indexes = {i["index"] for i in list_interfaces()}
    if interface_index not in valid_indexes:
        raise InterfaceNotFoundError(
            f"'{interface_index}' is not a currently available capture interface."
        )

    duration_seconds = max(_MIN_DURATION_SECONDS, min(duration_seconds, _MAX_DURATION_SECONDS))

    # Fixed, reviewed field list — metadata only, no payload fields.
    # ip.src/ip.dst only populate for IPv4 — IPv6 traffic (ICMPv6, IPv6-only
    # DNS/UDP, etc.) needs the separate ipv6.src/ipv6.dst fields, or its
    # addresses come back empty (confirmed via a user screenshot showing
    # blank Source/Destination on ICMPv6 rows).
    fields = ["frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
              "_ws.col.Protocol", "frame.len", "dns.qry.name"]
    cmd = [find_tshark(), "-i", interface_index, "-a", f"duration:{duration_seconds}", "-T", "fields", "-E", "separator=|"]
    for f in fields:
        cmd += ["-e", f]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=duration_seconds + 30)
    except FileNotFoundError as exc:
        raise TSharkNotFoundError(
            "tshark was not found. Install Wireshark (which includes TShark) from "
            "wireshark.org and ensure it's on PATH."
        ) from exc

    if result.returncode != 0 and not result.stdout:
        raise RuntimeError(
            f"tshark exited with an error (this often means the app needs to run as "
            f"Administrator for live capture): {result.stderr.strip()[:500]}"
        )

    protocol_counts: dict[str, int] = {}
    talker_counts: dict[str, int] = {}
    dns_queries: set[str] = set()
    unencrypted_findings: set[str] = set()
    packets: list[dict] = []  # per-packet metadata — never payload content, see module docstring
    total_packets = 0
    total_bytes = 0

    for line in result.stdout.splitlines():
        parts = line.split("|")
        if len(parts) < 8:
            continue
        time_epoch, ip_src, ip_dst, ipv6_src, ipv6_dst, proto, length, dns_qry = parts[:8]
        src = ip_src or ipv6_src
        dst = ip_dst or ipv6_dst
        total_packets += 1
        packet_len = 0
        try:
            packet_len = int(length)
            total_bytes += packet_len
        except ValueError:
            pass

        proto = proto.strip() or "Unknown"
        protocol_counts[proto] = protocol_counts.get(proto, 0) + 1

        if src and dst:
            talker_counts[f"{src} -> {dst}"] = talker_counts.get(f"{src} -> {dst}", 0) + 1

        if dns_qry:
            dns_queries.add(dns_qry)

        if proto.lower() in _UNENCRYPTED_PROTOCOLS and src and dst:
            unencrypted_findings.add(f"{proto} traffic observed between {src} and {dst} — unencrypted protocol.")

        if len(packets) < _MAX_PACKETS_LISTED:
            try:
                ts = datetime.fromtimestamp(float(time_epoch)).strftime("%H:%M:%S.%f")[:-3]
            except (ValueError, OSError):
                ts = time_epoch
            packets.append({
                "time": ts,
                "source": src or "—",
                "destination": dst or "—",
                "protocol": proto,
                "length": packet_len,
            })

    top_talkers = sorted(talker_counts.items(), key=lambda x: x[1], reverse=True)[:10]

    return {
        "durationSeconds": duration_seconds,
        "totalPackets": total_packets,
        "totalBytes": total_bytes,
        "protocolCounts": protocol_counts,
        "topTalkers": [{"pair": p, "count": c} for p, c in top_talkers],
        "dnsQueries": sorted(dns_queries)[:200],
        "unencryptedFindings": sorted(unencrypted_findings)[:100],
        "packets": packets,
        "packetsListTruncated": total_packets > _MAX_PACKETS_LISTED,
    }
