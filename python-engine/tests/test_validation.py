import pytest

from app.discovery.port_scanner import InvalidPortRangeError, validate_port_range
from app.discovery.scanner import TargetNotAuthorizedError, validate_target_host, validate_target_range


# ---- port ranges -----------------------------------------------------------

@pytest.mark.parametrize("value", ["80", "1-1000", "22,80,443", "1-100,443,8000-8080"])
def test_valid_port_ranges(value):
    assert validate_port_range(value) == value


def test_surrounding_whitespace_is_stripped_not_passed_on():
    # The cleaned value is what reaches Nmap, so a trailing newline can no
    # longer ride along (the old '$'-anchored regex accepted it raw).
    assert validate_port_range(" 80\n") == "80"


@pytest.mark.parametrize("value", [
    "80\n443",         # embedded newline
    "٨٠",              # Arabic-Indic digits: \d matched these, int() converted them
    "", "abc", "0", "65536", "100-50", "1-", "-5", "80;rm", "80 443", "1-2-3",
])
def test_invalid_port_ranges_rejected(value):
    with pytest.raises(InvalidPortRangeError):
        validate_port_range(value)


def test_port_range_size_cap():
    with pytest.raises(InvalidPortRangeError):
        validate_port_range("1-65535")
    assert validate_port_range("1-5000") == "1-5000"


# ---- target ranges ---------------------------------------------------------

def test_valid_private_ranges_are_normalized():
    assert str(validate_target_range("192.168.1.77/24")) == "192.168.1.0/24"
    assert str(validate_target_range("10.1.2.0/24")) == "10.1.2.0/24"
    assert str(validate_target_range("172.16.5.9")) == "172.16.5.9/32"


@pytest.mark.parametrize("value", [
    "192.168.1.0/255.255.255.0",   # netmask notation is refused, not passed to nmap
    "::1", "fd00::/8", "fe80::1",  # IPv6: clean ValueError, not an internal TypeError
    "192.168.1.0/24; rm -rf /", "192.168.1.1 --script x", "", "hello", "1.2.3", "٣.٣.٣.٣",
])
def test_malformed_targets_rejected_with_value_error(value):
    with pytest.raises(ValueError):
        validate_target_range(value)


@pytest.mark.parametrize("value", ["8.8.8.8/32", "1.1.1.0/24", "172.32.0.0/16", "11.0.0.0/24"])
def test_public_ranges_refused(value):
    with pytest.raises(TargetNotAuthorizedError):
        validate_target_range(value)


@pytest.mark.parametrize("value", ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/15"])
def test_oversized_ranges_refused(value):
    with pytest.raises(TargetNotAuthorizedError):
        validate_target_range(value)


def test_slash16_is_the_largest_allowed():
    assert validate_target_range("192.168.0.0/16").num_addresses == 65536


def test_single_host_validation():
    assert validate_target_host("192.168.1.10") == "192.168.1.10"
    for bad in ["192.168.1.0/24", "8.8.8.8", "::1", "192.168.1.10 -p 1", ""]:
        with pytest.raises((ValueError, TargetNotAuthorizedError)):
            validate_target_host(bad)
