"""
Headless MITM proxy daemon.

Owns the client+server socket pair and runs the select() event loop.
No GUI dependency — drive via .tick() from any scheduler (QTimer,
asyncio, threading.Timer, while-True loop).

Extracted from hack3270_libs/libhack3270.py:
  - client_connect (L779-801): blocking accept()
  - server_connect (L803-845): outbound connect, optional TLS
  - daemon (L1329-1471): the select() pump

What's stripped vs. legacy daemon():
  - Inline branches at L1381-1399 (capture_mask, aid_fuzzer, aid_spoof)
    become a single set_client_intercept() callback.
  - Inline hack_toggled block at L1414-1471 becomes the standard
    mutate() path — no toggle re-send, just always mutate.
  - API listener (L1334-1372) moves to api_server.py.

What's added:
  - Negotiation phase: until protocol.detect() returns True, traffic
    flows through protocol.negotiate_hook() instead of mutate().
    This is where LU-name spoofing (3270) and IBMRSEED stripping
    (5250) hook in.
  - Observer pattern: ESM passive fingerprinter, IND$FILE detector
    register via add_observer().
"""
import socket
import select
import ssl
import logging
from typing import Callable, Optional

from hackterm_core.protocol import Protocol, MutateOpts, NegotiateOpts
from hackterm_core.storage import Storage
from hackterm_core.starttls import StartTLSMitm

IAC, SB, SE = 0xFF, 0xFA, 0xF0
TELOPT_TTYPE, TELOPT_TN3270E = 0x18, 0x28


def looks_like_tls(data: bytes) -> bool:
    """TLS record header: content type 20-23, version major 3."""
    return (len(data) >= 3 and 0x14 <= data[0] <= 0x17
            and data[1] == 0x03 and data[2] <= 0x04)


def sniff_terminal_type(data: bytes) -> Optional[str]:
    """Pull the terminal type out of negotiation bytes, if present.
      TTYPE IS:              IAC SB 18 00 <name> IAC SE
      TN3270E DEVICE-TYPE:   IAC SB 28 02 (07 REQUEST | 04 IS) <name> [01 <lu>] IAC SE
    Returns the last one found."""
    found = None
    i = 0
    while True:
        i = data.find(bytes([IAC, SB]), i)
        if i == -1 or i + 3 >= len(data):
            return found
        end = data.find(bytes([IAC, SE]), i)
        if end == -1:
            return found
        body = data[i + 2:end]
        name = b""
        if len(body) >= 2 and body[0] == TELOPT_TTYPE and body[1] == 0x00:
            name = body[2:]
        elif (len(body) >= 3 and body[0] == TELOPT_TN3270E and body[1] == 0x02
              and body[2] in (0x04, 0x07)):
            name = body[3:].split(b"\x01", 1)[0]
        if name:
            try:
                found = name.decode("ascii")
            except UnicodeDecodeError:
                pass
        i = end + 2


BUFFER_SIZE = 16384  # legacy was 10000; bump slightly but keep modest
Observer = Callable[[bytes, str], None]
ClientIntercept = Callable[[bytes], Optional[bytes]]


class ProxyDaemon:
    """Single-connection MITM proxy.

    Lifecycle:
        d = ProxyDaemon(protocol, storage, listen_addr, target_addr)
        d.wait_for_client()      # blocks until emulator connects
        d.connect_to_server()    # connects to mainframe
        while running:
            d.tick()             # one select() pass, non-blocking
        d.close()
    """

    def __init__(self, protocol: Protocol, storage: Storage,
                 listen_addr: tuple[str, int],
                 target_addr: tuple[str, int],
                 use_tls: bool = False,
                 allow_broken_tls: bool = False,
                 starttls: bool = False,
                 client_cert: Optional[str] = None,
                 client_key: Optional[str] = None):
        if use_tls and starttls:
            raise ValueError("use_tls (implicit TLS) and starttls are mutually exclusive")
        self.protocol = protocol
        self.storage = storage
        self.listen_addr = listen_addr
        self.target_addr = target_addr
        self.use_tls = use_tls
        self.allow_broken_tls = allow_broken_tls
        self.starttls = starttls
        self.client_cert = client_cert
        self.client_key = client_key
        # Terminates Telnet START_TLS (opt 46) at the proxy so the client
        # leg stays plaintext. See starttls.py.
        self._starttls: Optional[StartTLSMitm] = (
            StartTLSMitm(allow_broken_tls=allow_broken_tls,
                         certfile=client_cert, keyfile=client_key)
            if starttls else None)

        self.mutate_opts = MutateOpts()
        self.negotiate_opts = NegotiateOpts()
        self.handshake_complete = False

        self._observers: list[Observer] = []
        self._ttype_listeners: list[Callable[[str], None]] = []
        self.terminal_type: Optional[str] = None
        self._tls_warned = False
        self._client_intercept: Optional[ClientIntercept] = None

        self._listener: Optional[socket.socket] = None
        self.client: Optional[socket.socket] = None
        self.server: Optional[socket.socket] = None

        self._log = logging.getLogger(__name__)

    # --- Connection lifecycle ----------------------------------------

    def wait_for_client(self) -> None:
        """Blocking accept(). Replaces client_connect (L779-801)."""
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(self.listen_addr)
        self._listener.listen(1)
        self._log.debug("waiting for client on %s", self.listen_addr)
        conn, peer = self._listener.accept()
        self._log.debug("client connected from %s", peer)
        self.client = conn

    def connect_to_server(self) -> None:
        """Connect to the mainframe. Replaces server_connect (L803-845)."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if self.use_tls:
            ctx = ssl._create_unverified_context()
            if self.client_cert:
                ctx.load_cert_chain(self.client_cert, self.client_key)
            if self.allow_broken_tls:
                ctx.minimum_version = ssl.TLSVersion.TLSv1
                ctx.set_ciphers("DEFAULT@SECLEVEL=0")
            sock = ctx.wrap_socket(sock, server_hostname=self.target_addr[0])
        sock.connect(self.target_addr)
        self.server = sock
        self._log.debug("connected to server %s", self.target_addr)

    def close(self) -> None:
        for s in (self.client, self.server, self._listener):
            if s:
                try:
                    s.close()
                except OSError:
                    pass
        self.client = None
        self.server = None
        self._listener = None

    # --- Hooks -------------------------------------------------------

    def add_observer(self, fn: Observer) -> None:
        """Register a callback for post-handshake traffic.
        fn(data: bytes, direction: 's2c'|'c2s')
        Used by: ESM passive fingerprinter, IND$FILE detector,
        state-machine recorder.
        """
        self._observers.append(fn)

    def add_terminal_type_listener(self, fn: Callable[[str], None]) -> None:
        """fn(terminal_type) is called whenever the negotiated terminal type
        is seen (TTYPE IS / TN3270E DEVICE-TYPE). Lets parsers learn the
        alternate screen size (e.g. IBM-3278-4-E -> 43x80)."""
        self._ttype_listeners.append(fn)
        if self.terminal_type:
            fn(self.terminal_type)

    def _notify(self, data: bytes, direction: str) -> None:
        """Run observers; one broken observer must not kill the proxy."""
        for obs in list(self._observers):
            try:
                obs(data, direction)
            except Exception:
                self._log.exception("observer %r failed on %s data (%d bytes)",
                                    getattr(obs, "__qualname__", obs), direction, len(data))

    def _negotiation_checks(self, data: bytes, direction: str) -> bool:
        """Sniff terminal type; flag TLS tunnelled through the proxy.
        Returns True if data is a TLS record."""
        tt = sniff_terminal_type(data)
        if tt and tt != self.terminal_type:
            self.terminal_type = tt
            self._log.info("terminal type: %s", tt)
            for fn in self._ttype_listeners:
                try:
                    fn(tt)
                except Exception:
                    self._log.exception("terminal-type listener failed")
        if looks_like_tls(data):
            if not self._tls_warned:
                self._tls_warned = True
                self._log.warning(
                    "TLS record seen %s during telnet negotiation: the emulator is "
                    "tunnelling TLS through the proxy, so nothing can be parsed or "
                    "mutated. Use -s (host does Telnet START_TLS) or -t (implicit "
                    "TLS port), and connect the emulator WITHOUT TLS (no 'L:').",
                    direction)
            return True
        return False

    def remove_observer(self, fn: Observer) -> None:
        """Unregister a callback. Safe to call even if fn was never added
        or was already removed (idempotent). Used by short-lived observers
        like StateFuzzer._wait_for_response.
        """
        try:
            self._observers.remove(fn)
        except ValueError:
            pass

    def set_client_intercept(self, fn: Optional[ClientIntercept]) -> None:
        """Register a callback for client->server traffic.
        fn(data) -> bytes (modified) | None (drop, don't forward)
        Replaces the inline branches at libhack3270.py:1381-1399.
        Used by: MaskInjector capture, AID spoofing, AID fuzzer.
        """
        self._client_intercept = fn

    def inject_to_server(self, data: bytes) -> None:
        """Send bytes directly to the server. Used by attack modules."""
        if not self.server:
            raise RuntimeError("not connected to server")
        self.storage.log("C", "injected", data)
        self.server.send(data)

    def inject_to_client(self, data: bytes) -> None:
        """Send bytes directly to the client. Used for replay."""
        if not self.client:
            raise RuntimeError("no client connected")
        self.client.send(data)

    # --- Event loop --------------------------------------------------

    def tick(self) -> None:
        """One select() pass, zero timeout. Call repeatedly.
        Replaces daemon (L1329-1471).
        """
        if not (self.client and self.server):
            return

        readable = [self.client, self.server]
        rlist, _, _ = select.select(readable, [], [], 0)

        if self.client in rlist:
            self._handle_client()

        if self.server in rlist:
            self._handle_server()

    @staticmethod
    def _recv(sock) -> bytes:
        """recv() that also drains plaintext buffered inside an SSLSocket.
        select() only watches the raw fd, so a second TLS record decrypted
        into the SSL buffer would otherwise sit there until more bytes
        arrive on the wire."""
        data = sock.recv(BUFFER_SIZE)
        if data and isinstance(sock, ssl.SSLSocket):
            while sock.pending():
                data += sock.recv(sock.pending())
        return data

    def _handle_client(self) -> None:
        try:
            data = self._recv(self.client)
        except (ConnectionResetError, OSError):
            # Abrupt close (RST) raises instead of returning b"". Treat same.
            data = b""
        if not data:
            # Empty recv = peer closed. Without this, the closed socket stays
            # in the select() readables and tick() busy-loops at 100% CPU
            # reading 0 bytes forever. Setting to None makes tick() early-return.
            self._log.debug("client disconnected")
            try:
                self.client.close()
            except OSError:
                pass
            self.client = None
            return

        if not self.handshake_complete:
            if self._starttls:
                data = self._starttls.filter_c2s(data)
                if not data:
                    return
            self._negotiation_checks(data, "c2s")
            data = self.protocol.negotiate_hook(data, "c2s", self.negotiate_opts)
            self.storage.log("C", "", data)
            self.server.send(data)
            return

        # Client intercept (capture_mask, aid_spoof, aid_fuzzer all live here)
        if self._client_intercept:
            modified = self._client_intercept(data)
            if modified is None:
                # Intercept consumed it (e.g. capture mode). Still log original.
                self.storage.log("C", "intercepted", data)
                return
            data = modified

        self._notify(data, "c2s")
        self.storage.log("C", "", data)
        self.server.send(data)

    def _handle_server(self) -> None:
        try:
            data = self._recv(self.server)
        except (ConnectionResetError, OSError):
            data = b""
        if not data:
            self._log.debug("server disconnected")
            try:
                self.server.close()
            except OSError:
                pass
            self.server = None
            return

        if not self.handshake_complete:
            if self._starttls:
                data = self._starttls_s2c(data)
                if not data:
                    return
            is_tls = self._negotiation_checks(data, "s2c")
            data = self.protocol.negotiate_hook(data, "s2c", self.negotiate_opts)
            self.storage.log("S", "", data)
            # A tunnelled TLS record is not 3270 data: stay in pass-through
            # so parsers/observers never chew on ciphertext.
            if not is_tls and self.protocol.detect(data):
                self.handshake_complete = True
                self._log.debug("handshake complete")
            self.client.send(data)
            return

        # Log ORIGINAL bytes before mutation — replay must be faithful
        self.storage.log("S", "", data)
        self._notify(data, "s2c")

        mutated = self.protocol.mutate(data, self.mutate_opts)
        self.client.send(mutated)

    def _starttls_s2c(self, data: bytes) -> bytes:
        """Run server negotiation bytes through the START_TLS terminator.
        Answers the server, upgrades the server socket when the host says
        FOLLOWS, and returns only what the client should see."""
        data, to_server, upgrade = self._starttls.filter_s2c(data)
        if to_server:
            self.storage.log("C", "starttls (proxy-generated)", to_server)
            self.server.send(to_server)
        if upgrade:
            try:
                self.server = self._starttls.upgrade(
                    self.server, server_hostname=self.target_addr[0])
            except (ssl.SSLError, OSError) as e:
                self._log.error("START_TLS handshake with server failed: %s", e)
                try:
                    self.server.close()
                except OSError:
                    pass
                self.server = None
                return b""
        return data
