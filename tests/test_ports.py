import pytest

from zenscan.ports import parse_port_spec
from zenscan.services import TOP_PORTS_UDP


def test_lists_ranges_and_prefixes():
    assert parse_port_spec("80,22,100-102")["tcp"] == [22, 80, 100, 101, 102]
    got = parse_port_spec("T:80,U:53", include_udp=True)
    assert got == {"tcp": [80], "udp": [53]}


def test_all_ports():
    assert len(parse_port_spec("-")["tcp"]) == 65535


@pytest.mark.parametrize("spec", ["0", "70000", "10-5", "abc"])
def test_invalid(spec):
    with pytest.raises(ValueError):
        parse_port_spec(spec)


@pytest.mark.parametrize("kwargs", [{"fast_mode": True}, {}, {"fast_mode": True, "top_ports": 500}])
def test_udp_stays_curated(kwargs):
    got = parse_port_spec(None, include_tcp=False, include_udp=True, **kwargs)
    assert got["udp"] == sorted(p for p, _ in TOP_PORTS_UDP)


def test_top_ports_counts():
    assert len(parse_port_spec(None, top_ports=1000)["tcp"]) == 1000
    assert len(parse_port_spec(None, fast_mode=True)["tcp"]) == 100
    assert len(parse_port_spec(None, top_ports=50, include_tcp=False, include_udp=True)["udp"]) == 50
