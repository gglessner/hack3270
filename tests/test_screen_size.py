"""Alternate screen sizes (model 3/4/5) and out-of-range addresses must not crash the parser."""
import pytest

from tn3270_v2 import TN3270, model_dims, rowcol_to_addr


def sba(addr: int) -> bytes:
    """14-bit SBA order."""
    return bytes([0x11, (addr >> 8) & 0x3F, addr & 0xFF])


@pytest.mark.parametrize("ttype,dims", [
    ("IBM-3278-2-E", (24, 80)), ("IBM-3279-3-E", (32, 80)),
    ("IBM-3278-4-E", (43, 80)), ("IBM-3279-5", (27, 132)),
    ("IBM-DYNAMIC", (24, 80)), ("", (24, 80)),
])
def test_model_dims(ttype, dims):
    assert model_dims(ttype) == dims


def test_ewa_model4_row30():
    p = TN3270()
    p.set_terminal_type("IBM-3278-4-E")
    addr = rowcol_to_addr(30, 10, 80)
    screen = p.parse(bytes([0x7E, 0xC3]) + sba(addr) + b"\xc8\xc9")  # EWA, "HI"
    assert (screen.rows, screen.cols) == (43, 80)
    assert screen.rendered[29][9:11] == ["H", "I"]


def test_write_keeps_alternate_size():
    p = TN3270()
    p.set_terminal_type("IBM-3278-4-E")
    p.parse(bytes([0x7E, 0xC3]))
    screen = p.parse(bytes([0xF1, 0xC3]) + sba(rowcol_to_addr(40, 1)) + b"\xc1")
    assert screen.rows == 43 and screen.rendered[39][0] == "A"


def test_ew_resets_to_default():
    p = TN3270()
    p.set_terminal_type("IBM-3278-4-E")
    p.parse(bytes([0x7E, 0xC3]))
    assert p.parse(bytes([0xF5, 0xC3])).rows == 24


def test_out_of_range_sba_does_not_crash():
    # Unknown model, host addresses row 30: wraps instead of IndexError
    p = TN3270()
    p.parse(bytes([0x7E, 0xC3]) + sba(rowcol_to_addr(30, 1)) + b"\xc1\xc2")
    p.parse(bytes([0xF1, 0xC3]) + sba(0x3FFF) + b"\xc1")


def test_out_of_range_ra_does_not_hang_or_crash():
    p = TN3270()
    p.parse(bytes([0xF5, 0xC3, 0x3C, 0x3F, 0xFF, 0x40]))
