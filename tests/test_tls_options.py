"""Legacy TLS settings must be explicitly enabled for each invocation."""
import importlib.util
from pathlib import Path
import ssl
import sys
from unittest.mock import MagicMock

import pytest

from hackterm_core.proxy import ProxyDaemon


@pytest.mark.parametrize("use_tls,allow_broken_tls", [
    (False, False), (False, True), (True, False), (True, True),
])
def test_tls_context_settings(monkeypatch, use_tls, allow_broken_tls):
    raw_socket = MagicMock()
    context = MagicMock()
    original_minimum = context.minimum_version
    create_context = MagicMock(return_value=context)
    monkeypatch.setattr("hackterm_core.proxy.socket.socket", lambda *args: raw_socket)
    monkeypatch.setattr("hackterm_core.proxy.ssl._create_unverified_context", create_context)
    daemon = ProxyDaemon(None, None, ("127.0.0.1", 3271), ("mainframe", 992),
                         use_tls=use_tls, allow_broken_tls=allow_broken_tls)

    daemon.connect_to_server()

    if not use_tls:
        create_context.assert_not_called()
        raw_socket.connect.assert_called_once_with(("mainframe", 992))
        return
    create_context.assert_called_once_with()
    context.wrap_socket.assert_called_once_with(raw_socket, server_hostname="mainframe")
    context.wrap_socket.return_value.connect.assert_called_once_with(("mainframe", 992))
    if allow_broken_tls:
        assert context.minimum_version == ssl.TLSVersion.TLSv1
        context.set_ciphers.assert_called_once_with("DEFAULT@SECLEVEL=0")
    else:
        assert context.minimum_version is original_minimum
        context.set_ciphers.assert_not_called()


@pytest.mark.parametrize("enabled", [False, True])
def test_cli_passes_tls_option(monkeypatch, enabled):
    import libhack3270

    fake_gui = MagicMock()
    constructor = MagicMock()
    monkeypatch.setitem(sys.modules, "gui", fake_gui)
    monkeypatch.setattr(libhack3270, "hack3270", constructor)
    entrypoint = Path(__file__).resolve().parents[1] / "hack3270.py"
    spec = importlib.util.spec_from_file_location("hack3270_cli", entrypoint)
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    argv = ["hack3270.py", "-t", "127.0.0.1", "992"]
    if enabled:
        argv.append("--allow-broken-tls")
    monkeypatch.setattr(sys, "argv", argv)

    cli.main()

    assert constructor.call_args.kwargs["allow_broken_tls"] is enabled
    assert constructor.call_args.kwargs["tls_enabled"] is True


@pytest.mark.parametrize("enabled", [False, True])
def test_shim_passes_tls_option(tmp_path, monkeypatch, enabled):
    import libhack3270

    monkeypatch.chdir(tmp_path)
    h = libhack3270.hack3270("127.0.0.1", 992, 3271,
                            tls_enabled=True, allow_broken_tls=enabled)
    try:
        assert h._daemon.use_tls is True
        assert h._daemon.allow_broken_tls is enabled
    finally:
        h.sql_con.close()
