"""Telnet START_TLS termination: filter state machine + proxy wiring."""
import ssl
from unittest.mock import MagicMock

import pytest

from hackterm_core.starttls import (
    StartTLSMitm, IAC, SB, SE, DO, WILL, START_TLS, FOLLOWS,
    WILL_STARTTLS, SB_FOLLOWS, IDLE, WAIT_FOLLOWS,
)
from hackterm_core.proxy import ProxyDaemon

DO_STARTTLS = bytes([IAC, DO, START_TLS])
SERVER_FOLLOWS = bytes([IAC, SB, START_TLS, FOLLOWS, IAC, SE])
DO_TN3270E = bytes([IAC, DO, 0x28])
TTYPE_SEND = bytes([IAC, SB, 0x18, 0x01, IAC, SE])


# --- filter ----------------------------------------------------------

def test_full_exchange_hidden_from_client():
    m = StartTLSMitm()
    to_c, to_s, up = m.filter_s2c(DO_STARTTLS)
    assert to_c == b"" and to_s == WILL_STARTTLS + SB_FOLLOWS and not up
    assert m.state == WAIT_FOLLOWS
    to_c, to_s, up = m.filter_s2c(SERVER_FOLLOWS)
    assert to_c == b"" and to_s == b"" and up


def test_split_across_reads():
    m = StartTLSMitm()
    for chunk in (bytes([IAC]), bytes([DO]), bytes([START_TLS])):
        _, to_s, _ = m.filter_s2c(chunk)
    assert to_s == WILL_STARTTLS + SB_FOLLOWS
    ups = [m.filter_s2c(bytes([b]))[2] for b in SERVER_FOLLOWS]
    assert ups == [False] * 5 + [True]


def test_other_negotiation_passes_through():
    m = StartTLSMitm()
    data = DO_TN3270E + TTYPE_SEND + bytes([IAC, IAC, 0xC1, IAC, 0xEF])
    assert m.filter_s2c(data) == (data, b"", False)
    assert m.state == IDLE


def test_bundled_do_keeps_other_options():
    m = StartTLSMitm()
    to_c, to_s, _ = m.filter_s2c(DO_STARTTLS + DO_TN3270E)
    assert to_c == DO_TN3270E and to_s == WILL_STARTTLS + SB_FOLLOWS


def test_client_starttls_stripped():
    m = StartTLSMitm()
    data = bytes([IAC, WILL, START_TLS]) + SB_FOLLOWS + DO_TN3270E
    assert m.filter_c2s(data) == DO_TN3270E


def test_follows_before_do_is_dropped_not_upgraded():
    m = StartTLSMitm()
    to_c, _, up = m.filter_s2c(SERVER_FOLLOWS)
    assert to_c == b"" and not up


def test_broken_tls_context(monkeypatch):
    ctx = MagicMock()
    ctx.options = 0
    monkeypatch.setattr("hackterm_core.starttls.ssl._create_unverified_context",
                        lambda: ctx)
    StartTLSMitm(allow_broken_tls=True).make_context()
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1
    ctx.set_ciphers.assert_called_once_with("DEFAULT@SECLEVEL=0")


# --- proxy wiring ----------------------------------------------------

def _daemon(starttls=True):
    protocol = MagicMock()
    protocol.negotiate_hook.side_effect = lambda d, *_: d
    protocol.detect.side_effect = lambda d: len(d) > 0 and d[0] != IAC
    d = ProxyDaemon(protocol, MagicMock(), ("127.0.0.1", 3271),
                    ("mainframe", 1023), starttls=starttls)
    d.client = MagicMock()
    d.server = MagicMock()
    return d


def test_proxy_upgrades_server_and_hides_from_client(monkeypatch):
    d = _daemon()
    raw_server = d.server
    tls_sock = MagicMock()
    upgrade = MagicMock(return_value=tls_sock)
    monkeypatch.setattr(d._starttls, "upgrade", upgrade)

    raw_server.recv.return_value = DO_STARTTLS
    d._handle_server()
    raw_server.send.assert_called_once_with(WILL_STARTTLS + SB_FOLLOWS)
    d.client.send.assert_not_called()

    raw_server.recv.return_value = SERVER_FOLLOWS
    d._handle_server()
    upgrade.assert_called_once()
    assert d.server is tls_sock
    assert not d.handshake_complete
    d.client.send.assert_not_called()

    # post-TLS negotiation reaches the client
    tls_sock.recv.return_value = DO_TN3270E
    tls_sock.pending.return_value = 0
    d._handle_server()
    d.client.send.assert_called_once_with(DO_TN3270E)


def test_proxy_without_starttls_is_passthrough():
    d = _daemon(starttls=False)
    d.server.recv.return_value = DO_STARTTLS
    d._handle_server()
    d.client.send.assert_called_once_with(DO_STARTTLS)


def test_starttls_and_tls_are_exclusive():
    with pytest.raises(ValueError):
        ProxyDaemon(None, None, ("127.0.0.1", 3271), ("mainframe", 992),
                    use_tls=True, starttls=True)
