"""Observer isolation, TLS-tunnel detection, terminal-type sniffing."""
from unittest.mock import MagicMock

from hackterm_core.proxy import ProxyDaemon, looks_like_tls, sniff_terminal_type

IAC, SB, SE = 0xFF, 0xFA, 0xF0
TTYPE_IS = bytes([IAC, SB, 0x18, 0x00]) + b"IBM-3278-4-E" + bytes([IAC, SE])
DEVTYPE_REQ = (bytes([IAC, SB, 0x28, 0x02, 0x07]) + b"IBM-3278-5-E"
               + b"\x01LU01" + bytes([IAC, SE]))


def _daemon():
    protocol = MagicMock()
    protocol.negotiate_hook.side_effect = lambda d, *_: d
    protocol.detect.side_effect = lambda d: len(d) > 0 and d[0] != IAC
    protocol.mutate.side_effect = lambda d, _: d
    d = ProxyDaemon(protocol, MagicMock(), ("127.0.0.1", 3271), ("mf", 23))
    d.client, d.server = MagicMock(), MagicMock()
    return d


def test_sniff_terminal_type():
    assert sniff_terminal_type(TTYPE_IS) == "IBM-3278-4-E"
    assert sniff_terminal_type(DEVTYPE_REQ) == "IBM-3278-5-E"
    assert sniff_terminal_type(bytes([IAC, 0xFD, 0x28])) is None


def test_looks_like_tls():
    assert looks_like_tls(b"\x16\x03\x01\x02\x00")
    assert looks_like_tls(b"\x17\x03\x03\x00\x20")
    assert not looks_like_tls(b"\xf5\xc3\x11")
    assert not looks_like_tls(bytes([IAC, 0xFD, 0x18]))


def test_ttype_listener_called():
    d = _daemon()
    seen = []
    d.add_terminal_type_listener(seen.append)
    d.client.recv.return_value = TTYPE_IS
    d._handle_client()
    assert seen == ["IBM-3278-4-E"] and d.terminal_type == "IBM-3278-4-E"


def test_tls_record_does_not_complete_handshake():
    d = _daemon()
    d.server.recv.return_value = b"\x16\x03\x03\x00\x5a" + b"\x00" * 10
    d._handle_server()
    assert not d.handshake_complete
    d.client.send.assert_called_once()


def test_broken_observer_does_not_kill_proxy():
    d = _daemon()
    d.handshake_complete = True
    good = MagicMock()
    d.add_observer(MagicMock(side_effect=IndexError("boom")))
    d.add_observer(good)
    d.server.recv.return_value = b"\xf5\xc3\xc1"
    d._handle_server()
    good.assert_called_once()
    d.client.send.assert_called_once_with(b"\xf5\xc3\xc1")
