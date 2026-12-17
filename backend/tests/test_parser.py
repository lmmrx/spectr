import ipaddress

from conftest import fixture_bytes

from spectr.discovery.nmap_parser import parse_nmap_xml
from spectr.discovery.sanitize import clean_hostname, clean_mac, clean_text, mac_is_randomized

TARGET = ipaddress.ip_network("192.168.10.0/24")


def test_parses_well_formed_output():
    r = parse_nmap_xml(fixture_bytes("discovery_ok.xml"), TARGET)
    assert r.complete and not r.errors
    assert r.nmap_version == "7.95"
    by_ip = {h.ip: h for h in r.hosts}
    assert set(by_ip) == {"192.168.10.1", "192.168.10.21", "192.168.10.40", "192.168.10.77"}
    sw = by_ip["192.168.10.1"]
    assert (sw.mac, sw.vendor, sw.hostname, sw.reason) == (
        "00:1A:2B:3C:4D:5E", "Cisco Systems", "core-sw1.hotel.local", "arp-response"
    )
    assert by_ip["192.168.10.77"].mac is None and by_ip["192.168.10.77"].hostname is None


def test_truncated_output_returns_partial():
    r = parse_nmap_xml(fixture_bytes("discovery_truncated.xml"), TARGET)
    assert not r.complete
    assert [h.ip for h in r.hosts] == ["192.168.10.1"]
    assert any("partial" in e for e in r.errors)


def test_empty_and_garbage_output():
    assert not parse_nmap_xml(b"", TARGET).complete
    r = parse_nmap_xml(b"\x00\xffnot xml at all", TARGET)
    assert not r.complete and r.hosts == []


def test_missing_finished_marker_is_incomplete():
    data = b'<?xml version="1.0"?><nmaprun version="7.95"><host><status state="up"/><address addr="192.168.10.9" addrtype="ipv4"/></host></nmaprun>'
    r = parse_nmap_xml(data, TARGET)
    assert len(r.hosts) == 1 and not r.complete


def test_error_exit_is_incomplete():
    data = b'<?xml version="1.0"?><nmaprun><runstats><finished exit="error" errormsg="x"/></runstats></nmaprun>'
    assert not parse_nmap_xml(data, TARGET).complete


def test_entity_expansion_rejected():
    bomb = b"""<?xml version="1.0"?>
<!DOCTYPE nmaprun [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]>
<nmaprun><host><status state="up"/><address addr="192.168.10.9" addrtype="ipv4"/><hostnames><hostname name="&c;"/></hostnames></host></nmaprun>"""
    r = parse_nmap_xml(bomb, TARGET)
    assert not r.complete and r.hosts == []
    assert any("forbidden" in e for e in r.errors)


def test_external_entity_rejected():
    xxe = b"""<?xml version="1.0"?>
<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]>
<nmaprun><host><status state="up"/><address addr="192.168.10.9" addrtype="ipv4"/><hostnames><hostname name="&x;"/></hostnames></host></nmaprun>"""
    r = parse_nmap_xml(xxe, TARGET)
    assert r.hosts == [] and not r.complete


def test_hostile_values_sanitized_and_out_of_scope_dropped():
    r = parse_nmap_xml(fixture_bytes("hostile.xml"), TARGET)
    by_ip = {h.ip: h for h in r.hosts}
    assert set(by_ip) == {"192.168.10.5", "192.168.10.6", "192.168.10.7"}
    assert r.dropped == 2  # 8.8.8.8 outside target, invalid IP
    assert r.nmap_version == "7.95"
    h5 = by_ip["192.168.10.5"]
    assert h5.hostname is None and h5.mac is None and h5.vendor is None
    h6 = by_ip["192.168.10.6"]
    assert h6.mac is None  # multicast MAC rejected
    assert h6.hostname is None
    assert [(s.protocol, s.port, s.name) for s in h6.services] == [("tcp", 9100, "jetdirect")]
    assert by_ip["192.168.10.7"].vendor == "Vendorgpj.exe with spaces"


def test_sanitizers():
    assert clean_text("a\x00b\x1b[31mc\u200bd", 100) == "ab[31mcd"
    assert clean_text("x" * 500, 10) == "x" * 10
    assert clean_text("   ", 10) is None
    assert clean_hostname("Front-Desk.Hotel.Local.") == "front-desk.hotel.local"
    assert clean_hostname("a" * 64 + ".local") is None
    assert clean_hostname("bad host") is None
    assert clean_hostname("x..y") is None
    assert clean_mac("00-1a-2b-3c-4d-5e") == "00:1A:2B:3C:4D:5E"
    assert clean_mac("00:1a:2b-3c:4d:5e") is None
    assert clean_mac("FF:FF:FF:FF:FF:FF") is None
    assert clean_mac("00:00:00:00:00:00") is None
    assert mac_is_randomized("DA:A1:19:00:00:01")
    assert not mac_is_randomized("00:1A:2B:3C:4D:5E")
