from app.discovery.scanner import devices_from_hosts
from app.common.nmap_xml import parse_nmap_xml

SAMPLE = """<?xml version="1.0"?>
<nmaprun scanner="nmap">
 <host><status state="up"/>
  <address addr="192.168.1.1" addrtype="ipv4"/>
  <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="TP-Link"/>
  <hostnames><hostname name="router.lan" type="PTR"/></hostnames>
  <ports>
   <port protocol="tcp" portid="22"><state state="open"/>
     <service name="ssh" product="OpenSSH" version="7.4" extrainfo="protocol 2.0" method="probed">
       <cpe>cpe:/a:openbsd:openssh:7.4</cpe></service></port>
   <port protocol="tcp" portid="23"><state state="closed"/><service name="telnet"/></port>
   <port protocol="tcp" portid="80"><state state="open"/><service name="http" method="table"/></port>
  </ports></host>
 <host><status state="up"/>
  <address addr="192.168.1.50" addrtype="ipv4"/>
  <address addr="11:22:33:44:55:66" addrtype="mac"/>
 </host>
 <host><status state="down"/><address addr="192.168.1.99" addrtype="ipv4"/></host>
</nmaprun>"""


def test_parse_hosts_and_skip_down():
    hosts = parse_nmap_xml(SAMPLE)
    assert [h["ip"] for h in hosts] == ["192.168.1.1", "192.168.1.50"]
    assert hosts[0]["vendor"] == "TP-Link" and hosts[0]["hostnames"] == ["router.lan"]


def test_open_ports_services_and_cpes():
    devices = devices_from_hosts(parse_nmap_xml(SAMPLE), resolve_hostnames=False)
    router = devices[0]
    assert router["openPorts"] == [22, 80]               # closed port 23 excluded
    assert router["services"][22] == "ssh OpenSSH 7.4"
    assert router["cpes"][22] == ["cpe:/a:openbsd:openssh:7.4"]
    assert router["manufacturer"] == "TP-Link"


def test_host_with_no_open_ports_is_still_returned():
    # Regression for the "invisible devices" bug: a phone/IoT device with
    # nothing open must still come back so the C# side can record it.
    devices = devices_from_hosts(parse_nmap_xml(SAMPLE), resolve_hostnames=False)
    quiet = devices[1]
    assert quiet["ipAddress"] == "192.168.1.50"
    assert quiet["openPorts"] == [] and quiet["macAddress"] == "11:22:33:44:55:66"


def test_service_confirmation_flag_distinguishes_probed_from_guessed():
    devices = devices_from_hosts(parse_nmap_xml(SAMPLE), resolve_hostnames=False)
    assert devices[0]["serviceConfirmed"] == {22: True, 80: False}   # ssh was probed, http was a port-number guess
    assert devices[1]["serviceConfirmed"] == {}
