"""
Parses Nmap's XML output (-oX) with the standard library. Replaces the
python-nmap wrapper (a GPL-licensed dependency) and keeps data the wrapper
dropped, notably the CPE identifiers Nmap's -sV emits, which the CPE-precise
CVE matching phase needs.
"""
import xml.etree.ElementTree as ET


def parse_nmap_xml(xml_text: str) -> list[dict]:
    root = ET.fromstring(xml_text)
    hosts: list[dict] = []

    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue

        ip = mac = vendor = None
        for address in host.findall("address"):
            addr_type = address.get("addrtype")
            if addr_type in ("ipv4", "ipv6") and ip is None:
                ip = address.get("addr")
            elif addr_type == "mac":
                mac = address.get("addr")
                vendor = address.get("vendor") or None
        if ip is None:
            continue

        hostnames = [h.get("name") for h in host.findall("hostnames/hostname") if h.get("name")]

        ports = []
        for port in host.findall("ports/port"):
            state_el = port.find("state")
            service_el = port.find("service")
            try:
                port_number = int(port.get("portid", ""))
            except ValueError:
                continue
            ports.append({
                "port": port_number,
                "protocol": port.get("protocol", "tcp"),
                "state": state_el.get("state", "unknown") if state_el is not None else "unknown",
                "service": service_el.get("name", "") if service_el is not None else "",
                "product": service_el.get("product", "") if service_el is not None else "",
                "version": service_el.get("version", "") if service_el is not None else "",
                "extraInfo": service_el.get("extrainfo", "") if service_el is not None else "",
                # "probed" = Nmap confirmed the service by talking to it; "table" = it only guessed from the port number.
                "method": service_el.get("method", "") if service_el is not None else "",
                "cpes": [c.text for c in service_el.findall("cpe") if c.text] if service_el is not None else [],
            })

        hosts.append({"ip": ip, "mac": mac, "vendor": vendor, "hostnames": hostnames, "ports": ports})

    return hosts
