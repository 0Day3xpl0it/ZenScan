import json
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from pymap.models import HostResult, PortResult
from pymap.output import format_greppable, format_json, format_normal, format_xml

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
    for text in (format_normal(hosts, 1.0, "x"), format_greppable(hosts)):
        assert "139/" in text
        assert "\x00" not in text and "\x1b" not in text


def test_start_time_is_the_start():
    when = datetime(2020, 1, 2, 3, 4, tzinfo=timezone.utc)
    assert "at 2020-01-02 03:04 UTC" in format_normal([], 99.0, "x", started_at=when)
    host = dirty_host()
    host.start_time = when.timestamp()
    assert "at 2020-01-02 03:04 UTC" in format_normal([host], 99.0, "x")
