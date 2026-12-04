import pytest

from zenscan.targets import collect_targets, expand_target_spec


@pytest.mark.parametrize("spec,count", [("192.168.1.0/24", 254), ("10.0.0.5/32", 1), ("10.0.0.0/31", 2)])
def test_cidr_sizes(spec, count):
    assert len(expand_target_spec(spec)) == count


def test_octet_ranges():
    ips = [ip for _, ip in expand_target_spec("10.0.0-1.1,3")]
    assert ips == ["10.0.0.1", "10.0.0.3", "10.0.1.1", "10.0.1.3"]


@pytest.mark.parametrize("spec", ["10.0.0.300-301", "2001:db8::/64", "10.0.0.0/8", "0-255.0-255.0-255.1"])
def test_rejected(spec):
    with pytest.raises(ValueError):
        expand_target_spec(spec)


def test_comment_ignored():
    assert expand_target_spec("# note") == []


def test_large_exclude_is_allowed():
    got = collect_targets(["10.0.0.1", "192.168.1.1"], ["10.0.0.0/8"])
    assert got == [("192.168.1.1", "192.168.1.1")]


def test_exclude_single_and_duplicates():
    got = collect_targets(["10.0.0.1-3", "10.0.0.2"], ["10.0.0.1"])
    assert [ip for _, ip in got] == ["10.0.0.2", "10.0.0.3"]


def test_combined_total_is_capped():
    with pytest.raises(ValueError, match="Too many targets"):
        collect_targets(["10.0.0.0/16", "10.1.0.0/16"], [])
