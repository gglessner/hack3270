"""
Telnet START_TLS (option 46) termination for the MITM proxy.

Some TN3270 servers (e.g. z/OS Comm Server with negotiated TLS) start in
plaintext and upgrade via Telnet START_TLS. Passed straight through, the
emulator negotiates TLS end-to-end with the host *through* the proxy, so
everything after the handshake is ciphertext: hack fields, the ESM
fingerprinter and the screen parser all operate on garbage, and any
mutation breaks the record MAC on the client
("SSL_read: decryption failed or bad record mac").

With StartTLSMitm in the negotiation path:

    emulator --(plaintext TN3270)--> proxy --(START_TLS + TLS)--> host

  * Server IAC DO START_TLS        -> swallowed; proxy answers the server with
                                      IAC WILL START_TLS + IAC SB START_TLS FOLLOWS IAC SE
                                      (same sequence x3270 sends).
  * Server IAC SB START_TLS FOLLOWS -> swallowed; caller upgrades the server
                                      socket with upgrade().
  * Host restarts telnet negotiation over TLS; it is forwarded to the
    emulator in plaintext. The emulator never sees option 46.
  * START_TLS verbs/subnegs sent by the client are stripped.
"""
import logging
import socket
import ssl
from typing import Optional

log = logging.getLogger(__name__)

IAC, SB, SE = 0xFF, 0xFA, 0xF0
WILL, WONT, DO, DONT = 0xFB, 0xFC, 0xFD, 0xFE
START_TLS = 0x2E
FOLLOWS = 0x01

WILL_STARTTLS = bytes([IAC, WILL, START_TLS])
SB_FOLLOWS = bytes([IAC, SB, START_TLS, FOLLOWS, IAC, SE])

IDLE, WAIT_FOLLOWS, DONE = "idle", "wait_follows", "done"


class StartTLSMitm:
    def __init__(self, allow_broken_tls: bool = False,
                 certfile: Optional[str] = None,
                 keyfile: Optional[str] = None):
        self.state = IDLE
        self.allow_broken_tls = allow_broken_tls
        self.certfile = certfile
        self.keyfile = keyfile
        self.leftover = b""
        self._buf = {"s2c": b"", "c2s": b""}

    # --- Filtering ---------------------------------------------------

    def filter_s2c(self, data: bytes) -> tuple[bytes, bytes, bool]:
        """Server->client bytes. Returns (to_client, to_server, upgrade_now)."""
        return self._filter(data, "s2c")

    def filter_c2s(self, data: bytes) -> bytes:
        """Client->server bytes with START_TLS chatter removed."""
        out, _, _ = self._filter(data, "c2s")
        return out

    def _filter(self, data: bytes, d: str) -> tuple[bytes, bytes, bool]:
        data = self._buf[d] + data
        self._buf[d] = b""
        fwd = bytearray()
        reply = bytearray()
        upgrade = False
        i, n = 0, len(data)

        while i < n:
            b = data[i]
            if b != IAC:
                fwd.append(b)
                i += 1
                continue
            if i + 1 >= n:                       # split IAC
                self._buf[d] = data[i:]
                break
            cmd = data[i + 1]

            if cmd in (WILL, WONT, DO, DONT):
                if i + 2 >= n:
                    self._buf[d] = data[i:]
                    break
                if data[i + 2] == START_TLS:
                    if d == "s2c" and cmd == DO and self.state == IDLE:
                        log.info("[starttls] server DO START_TLS: proxy answering, hidden from client")
                        reply += WILL_STARTTLS + SB_FOLLOWS
                        self.state = WAIT_FOLLOWS
                    else:
                        log.debug("[starttls] dropped %s verb 0x%02x START_TLS", d, cmd)
                    i += 3
                    continue
                fwd += data[i:i + 3]
                i += 3
                continue

            if cmd == SB:
                end = _find_se(data, i + 2)
                if end == -1:
                    self._buf[d] = data[i:]
                    break
                sb = data[i:end + 2]
                if len(sb) > 3 and sb[2] == START_TLS:
                    if (d == "s2c" and sb[3] == FOLLOWS
                            and self.state == WAIT_FOLLOWS):
                        log.info("[starttls] server FOLLOWS: upgrading server leg")
                        upgrade = True
                        self.leftover = data[end + 2:]
                        if self.leftover:
                            log.warning("[starttls] %d unexpected bytes after FOLLOWS",
                                        len(self.leftover))
                        break
                    i = end + 2
                    continue
                fwd += sb
                i = end + 2
                continue

            fwd += data[i:i + 2]                 # IAC IAC, IAC EOR, IAC NOP ...
            i += 2

        return bytes(fwd), bytes(reply), upgrade

    # --- TLS upgrade -------------------------------------------------

    def make_context(self) -> ssl.SSLContext:
        ctx = ssl._create_unverified_context()
        if self.allow_broken_tls:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.set_ciphers("DEFAULT@SECLEVEL=0")
            ctx.options |= getattr(ssl, "OP_LEGACY_SERVER_CONNECT", 0x4)
        if self.certfile:
            ctx.load_cert_chain(self.certfile, self.keyfile)
        return ctx

    def upgrade(self, sock: socket.socket, server_hostname: Optional[str] = None,
                timeout: float = 15.0) -> ssl.SSLSocket:
        """Run the TLS handshake on the server socket (proxy = TLS client)
        and return the SSLSocket. Caller must swap it in for the raw socket."""
        prev_timeout = sock.gettimeout()
        sock.settimeout(timeout)
        tls = self.make_context().wrap_socket(sock, server_hostname=server_hostname or None)
        tls.settimeout(prev_timeout)
        self.state = DONE
        log.info("[starttls] server leg TLS up: %s %s", tls.version(), tls.cipher())
        try:
            der = tls.getpeercert(binary_form=True)
            if der:
                log.info("[starttls] server certificate:\n%s", ssl.DER_cert_to_PEM_cert(der))
        except (ssl.SSLError, ValueError):
            pass
        return tls


def _find_se(data: bytes, start: int) -> int:
    """Index of IAC SE at/after start, skipping escaped IAC IAC. -1 if absent."""
    j, n = start, len(data)
    while j < n - 1:
        if data[j] == IAC:
            if data[j + 1] == SE:
                return j
            if data[j + 1] == IAC:
                j += 2
                continue
        j += 1
    return -1
