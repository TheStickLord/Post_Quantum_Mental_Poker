"""Playing over TCP: an encrypted connection, and a ``NetworkTable`` for two computers.

    # on the host's computer
    tb = NetworkTable.host(code)                    # waits for the other player to connect
    # on the other player's computer
    tb = NetworkTable.join("192.168.1.20", code)

Both programs then run the *same* game script in lockstep (``tb.setup()``,
``tb.shuffle()``, ``tb.draw(p)``, ``tb.reveal(card)``, ``tb.end()``). Each side keeps its
own transcript and checks every message itself, exactly like the in-memory ``Table``.

The connection
--------------
Both players know a 4-letter **game code** (``make_code()``; the host's program prints it,
the host tells the other player, e.g. by text message). The code is turned into keys with
scrypt and random salts from both sides, and every frame is encrypted (SHAKE256 keystream)
and authenticated (HMAC-SHA256), with a counter per direction so frames cannot be
replayed, dropped or reordered unnoticed. Someone without the code can neither read the
game (the private draw shares must reach only the drawer) nor inject messages. These are
symmetric primitives, so a quantum computer doesn't break them.

A 4-letter code is easy to type but small: 456,976 possibilities. Joining with a wrong
code just fails, but someone who *records* the traffic could try every code offline. The
expensive scrypt setting (~0.25 s per try) makes that take about 30 hours of one CPU
core, so it protects a casual game, not a determined attacker.

Frame on the wire: 8-byte big-endian length, ciphertext, 32-byte tag.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import socket
import struct
import time

from .node import CheatDetected, Msg, Player, PlayerNode
from .protocol import ProtocolError, decode, encode
from .state import MAX_VALUE
from .table import Table

DEFAULT_PORT = 5151
MAGIC = b"MIXCARDS-NET-1\n"
MAX_FRAME = 512 << 20          # a 52-card shuffle proof is ~97 MB


class WrongCode(ConnectionError):
    """The other side used a different game code (or the connection was tampered with)."""


class Disconnected(ConnectionError):
    """The other player closed the connection."""


CODE_LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
CODE_LENGTH = 4
# scrypt cost: ~0.25 s and 128 MB per try. With only 26^4 = 456,976 codes, this is what
# makes trying every code (to read a recorded game) slow: about 30 hours on one CPU core.
SCRYPT_N = 2 ** 17


def make_code() -> str:
    """A fresh random game code: 4 letters, e.g. 'QFXK'."""
    return "".join(secrets.choice(CODE_LETTERS) for _ in range(CODE_LENGTH))


def check_code(code: str) -> str:
    """Normalize a typed code (case and spaces don't matter); raise ValueError if invalid."""
    c = code.strip().upper().replace(" ", "")
    if len(c) != CODE_LENGTH or any(ch not in CODE_LETTERS for ch in c):
        raise ValueError(f"a game code is {CODE_LENGTH} letters, e.g. QFXK")
    return c


def _norm(code: str) -> bytes:
    return check_code(code).encode()


# ------------------------------------------------------------------ connection

class Connection:
    """An encrypted, authenticated message pipe over one TCP socket."""

    def __init__(self, sock: socket.socket, code: str, is_host: bool):
        self.sock = sock
        self.bytes_sent = self.bytes_received = 0
        # where time goes, in seconds (see ``timing()``)
        self.wait_s = 0.0           # blocked until the other side started sending (it was busy)
        self.net_s = 0.0            # moving data: receiving the rest of a message, and sending
        mine = os.urandom(16)
        self._raw_send(MAGIC + mine)
        hello = self._raw_recv(len(MAGIC) + 16)
        if hello[:len(MAGIC)] != MAGIC:
            raise ProtocolError("the other side is not a mixcards game")
        theirs = hello[len(MAGIC):]
        host_salt, join_salt = (mine, theirs) if is_host else (theirs, mine)
        master = hashlib.scrypt(_norm(code), salt=b"mixcards-net|" + host_salt + join_salt,
                                n=SCRYPT_N, r=8, p=1, dklen=64, maxmem=256 << 20)
        k = lambda label: hashlib.shake_256(master + label).digest(32)  # noqa: E731
        h2j, j2h = (k(b"enc h2j"), k(b"mac h2j")), (k(b"enc j2h"), k(b"mac j2h"))
        self._send_keys, self._recv_keys = (h2j, j2h) if is_host else (j2h, h2j)
        self._send_n = self._recv_n = 0

    # ---------------------------------------------------------- raw I/O
    def _raw_send(self, data: bytes):
        t0 = time.perf_counter()
        self.sock.sendall(data)
        self.net_s += time.perf_counter() - t0
        self.bytes_sent += len(data)

    def timing(self) -> tuple[float, float]:
        """(seconds waiting for the other player, seconds moving data) so far."""
        return self.wait_s, self.net_s

    def _raw_recv(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self.sock.recv(min(n - len(buf), 1 << 20))
            if not chunk:
                raise Disconnected("the other player disconnected")
            buf += chunk
        self.bytes_received += n
        return bytes(buf)

    @staticmethod
    def _xor(data: bytes, key: bytes, n: int) -> bytes:
        stream = hashlib.shake_256(key + n.to_bytes(8, "big")).digest(len(data))
        return (int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")).to_bytes(len(data), "little")

    # -------------------------------------------------------- messages
    def send(self, m: Msg):
        body = encode(m)
        enc, mac = self._send_keys
        ct = self._xor(body, enc, self._send_n)
        head = struct.pack(">Q", len(ct))
        tag = hmac.new(mac, self._send_n.to_bytes(8, "big") + head + ct, hashlib.sha256).digest()
        self._raw_send(head + ct + tag)
        self._send_n += 1

    def recv(self) -> Msg:
        t0 = time.perf_counter()
        (n,) = struct.unpack(">Q", self._raw_recv(8))      # arrives once the other side starts sending
        t1 = time.perf_counter()
        if n > MAX_FRAME:
            raise ProtocolError(f"frame of {n} bytes is too large")
        ct = self._raw_recv(n)
        tag = self._raw_recv(32)
        self.wait_s += t1 - t0
        self.net_s += time.perf_counter() - t1
        enc, mac = self._recv_keys
        want = hmac.new(mac, self._recv_n.to_bytes(8, "big") + struct.pack(">Q", n) + ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, want):
            raise WrongCode("message failed authentication: wrong game code, or the connection was tampered with")
        body = self._xor(ct, enc, self._recv_n)
        self._recv_n += 1
        return decode(body)

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


class Listener:
    """Listen for the other player. ``port=0`` picks a free port (see ``.port``)."""

    def __init__(self, port: int = DEFAULT_PORT, bind: str = ""):
        self.sock = socket.create_server((bind, port))
        self.port = self.sock.getsockname()[1]

    def accept(self, code: str) -> Connection:
        try:
            sock, _addr = self.sock.accept()
        finally:
            self.sock.close()
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return Connection(sock, code, is_host=True)


def connect(address: str, code: str, port: int = DEFAULT_PORT, timeout: float = 30.0) -> Connection:
    sock = socket.create_connection((address, port), timeout=timeout)
    sock.settimeout(None)                      # shuffles can take minutes; wait as long as needed
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return Connection(sock, code, is_host=False)


def local_addresses() -> list[str]:
    """This computer's IP addresses, to tell the other player (best effort)."""
    out = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))       # no packet is sent; this just picks the outgoing interface
        out.append(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        for ip in socket.gethostbyname_ex(socket.gethostname())[2]:
            if ip not in out and not ip.startswith("127."):
                out.append(ip)
    except OSError:
        pass
    return out or ["127.0.0.1"]


# ----------------------------------------------------------------------- table

class NetworkTable(Table):
    """A ``Table`` with one local player; the other player is on the far end of ``conn``.

    Only the three message-moving methods differ from ``Table``: my messages are applied
    locally *and* sent, the other player's messages are received and checked locally.
    Two players for now (the host is seat 0)."""

    def __init__(self, seat: int, conn: Connection, deck_size: int, values: list[int], player_cls=Player):
        if seat not in (0, 1):
            raise ValueError("seat must be 0 (host) or 1 (joiner)")
        if len(values) != deck_size or len(set(values)) != deck_size or \
                any(not 0 <= v < MAX_VALUE for v in values):
            raise ValueError("need deck_size distinct card values")
        self.n = 2
        self.seat = seat
        self.conn = conn
        self.deck_size = deck_size
        self.values = list(values)
        self.node = PlayerNode(seat, deck_size, player_cls)
        self.nodes = [self.node]
        self.native = self.node.native
        self.game_id = os.urandom(16).hex()            # only the host's is used

    @classmethod
    def host(cls, code: str, port: int = DEFAULT_PORT, deck_size: int = 8, values: list[int] | None = None,
             player_cls=Player, listener: Listener | None = None) -> "NetworkTable":
        """Wait for the other player to connect, then agree on the game."""
        values = list(range(deck_size)) if values is None else list(values)
        conn = (listener or Listener(port)).accept(code)
        tb = cls(0, conn, deck_size, values, player_cls)
        conn.send(Msg("hello", 0, {"deck": deck_size, "values": values}))
        return tb

    @classmethod
    def join(cls, address: str, code: str, port: int = DEFAULT_PORT, player_cls=Player) -> "NetworkTable":
        """Connect to the host and accept the game they set up."""
        conn = connect(address, code, port)
        hello = conn.recv()
        if hello.kind != "hello" or hello.sender != 0:
            raise ProtocolError("expected the host's hello")
        return cls(1, conn, hello.data["deck"], hello.data["values"], player_cls)

    # -------------------------------------------------- moving messages
    @property
    def view(self) -> PlayerNode:
        return self.node

    @property
    def player(self) -> Player:
        """My player: my secrets and the values of the cards in my hand."""
        return self.node.player

    @property
    def players(self) -> list:
        """Only my own player exists here; the other seat is ``None``."""
        return [self.node.player if i == self.seat else None for i in range(self.n)]

    def _recv_from(self, seat: int) -> Msg:
        m = self.conn.recv()
        if m.sender != seat:
            raise CheatDetected(1 - self.seat, f"sent a message as player {m.sender} out of turn")
        return m

    def _apply(self, m: Msg, fn):
        try:
            fn(m)
        except CheatDetected:
            raise
        except Exception as e:  # a malformed message from the other player
            raise CheatDetected(m.sender, f"malformed {m.kind!r} message: {type(e).__name__}: {e}") from None

    def _publish(self, seat: int, make) -> Msg:
        if seat == self.seat:
            m = make(self.node)
            self.conn.send(m)
        else:
            m = self._recv_from(seat)
        self._apply(m, self.node.receive)
        return m

    def _send_private(self, seat: int, to: int, make) -> None:
        if seat == self.seat:
            self.conn.send(make(self.node))
        elif to == self.seat:
            m = self._recv_from(seat)
            if m.kind != "share":
                raise CheatDetected(seat, f"expected a private share, got {m.kind!r}")
            self._apply(m, self.node.receive_private)

    def _everyone(self, step) -> list:
        return [step(self.node)]

    def sync(self, label: str = ""):
        """Wait until the other player has also got here. Steps finish at different times
        on the two computers (e.g. the host checks the joiner's shuffle proof while the
        joiner is already done), so call this at the end of a step before timing it.
        It's a control message only; nothing goes into the transcript."""
        self.conn.send(Msg("sync", self.seat, {"label": label}))
        m = self.conn.recv()
        if m.kind != "sync" or m.data.get("label") != label:
            raise CheatDetected(1 - self.seat, f"expected sync {label!r}, got {m.kind!r}")

    def close(self):
        self.conn.close()
