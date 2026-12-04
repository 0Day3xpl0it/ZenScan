import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from zenscan.models import HostResult, PortResult
from zenscan.output import format_greppable, format_json, format_normal, format_xml

DIRTY = "a\x00\x81\x1b\ud800b"


def dirty_host():
    port = PortResult(139, "tcp", "open", "syn-ack", "netbios-ssn", product=DIRTY,
                      banner=DIRTY, scripts={"banner": DIRTY + "\nsecond"})
    return HostResult("10.0.0.1", "10.0.0.1", hostname="box", ports=[port])


def test_xml_survives_control_bytes():
    root = ET.fromstring(format_xml([dirty_host()], 1.0, "x"))
    assert root.find(".//script").get("output") == "ab\nsecond"


def test_other_formats():
    hosts = [dirty_host()]
    assert json.loads(format_json(hosts, 1.0, "x"))["hosts"][0]["ports"][0]["port"] == 139
    for text in (format_normal(hosts, 1.0), format_greppable(hosts)):
        assert "139/" in text
        assert "\x00" not in text and "\x1b" not in text


def test_start_time_is_the_start():
    when = datetime(2020, 1, 2, 3, 4, tzinfo=timezone.utc)
    assert "at 2020-01-02 03:04 UTC" in format_normal([], 99.0, started_at=when)
    host = dirty_host()
    host.start_time = when.timestamp()
    assert "at 2020-01-02 03:04 UTC" in format_normal([host], 99.0)


def test_open_keeps_possibly_open_ports_and_drops_empty_hosts():
    states = ("open|filtered", "unfiltered", "closed")
    some = HostResult(target="a", ip="10.0.0.1", status="up")
    some.ports = [PortResult(i, "udp", s, "r", service="x") for i, s in enumerate(states, 1)]
    none = HostResult(target="b", ip="10.0.0.2", status="up")
    none.ports = [PortResult(9, "tcp", "closed", "r", service="x")]
    text = format_normal([some, none], 1.0, open_only=True)
    assert "1/udp" in text and "2/udp" in text and "3/udp" not in text
    assert "10.0.0.2" not in text and "(2 host(s) up)" in text
    assert "10.0.0.2" in format_normal([some, none], 1.0)
    assert "10.0.0.2" in format_normal([none], 1.0, open_only=True, ping_only=True)


def test_json_removes_control_characters():
    bad = "a\x1b\x00b"
    host = HostResult(target=bad, ip="10.0.0.1", status="up", hostname=bad)
    port = PortResult(80, "tcp", "open", "syn-ack", service=bad, product=bad, version=bad, extrainfo=bad)
    port.scripts = {"banner": bad + "\nnext"}
    host.ports = [port]
    data = json.loads(format_json([host], 1.0, bad))
    out = data["hosts"][0]
    p = out["ports"][0]
    assert {data["args"], out["target"], out["hostname"], p["service"], p["product"], p["version"], p["extrainfo"]} == {"ab"}
    assert p["scripts"] == {"banner": "ab\nnext"}


def test_scanned_data_cannot_forge_report_lines():
    host = HostResult(target="10.0.0.1", ip="10.0.0.1", status="up", hostname="a\nHost: 10.9.9.9\tx")
    host.ports = [PortResult(80, "tcp", "open", "syn-ack", service="http\nforged", product="p\n22/tcp open")]
    grep = format_greppable([host]).splitlines()
    assert len(grep) == 3 and all(line.startswith("Host: 10.0.0.1 ") for line in grep[1:])
    assert all(line.count("\t") == 1 for line in grep[1:])
    lines = format_normal([host], 1.0).splitlines()
    assert not any(line.startswith(("Host: 10.9", "forged", "22/tcp")) for line in lines)
