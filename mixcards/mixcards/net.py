"""Playing over TCP: an encrypted connection, and a ``NetworkTable`` for 2 or more computers.

    # on the host's computer
    tb = NetworkTable.host(code, players=3)         # waits for the other players to connect
    # on each other player's computer
    tb = NetworkTable.join("192.168.1.20", code)

All programs then run the *same* game script in lockstep (``tb.setup()``,
``tb.shuffle()``, ``tb.draw(p)``, ``tb.reveal(card)``, ``tb.end()``). Each side keeps its
own transcript and checks every message itself, exactly like the in-memory ``Table``.

Seats and the mesh
------------------
The host is seat 0; joiners get seats 1, 2, ... in the order they connect. Every pair of
players has its own encrypted connection (a full mesh), so private draw shares go
straight to the drawer and no player relays anyone else's messages. The host tells each
joiner where the earlier joiners listen; with 3+ players, joiners must therefore be
reachable by each other too (same network or VPN). At every ``sync`` the players compare
transcript hashes, so someone sending different messages to different players is caught.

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
import select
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
        self.peer = ""              # the other side's IP address, if known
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
    """Listen for other players. ``port=0`` picks a free port (see ``.port``)."""

    def __init__(self, port: int = DEFAULT_PORT, bind: str = ""):
        self.sock = socket.create_server((bind, port))
        self.port = self.sock.getsockname()[1]

    def accept(self, code: str, abort: socket.socket | None = None) -> Connection:
        """Wait for the next player. If ``abort`` becomes readable first (e.g. the host
        closed the connection), raise ``Disconnected``."""
        if abort is not None:
            ready, _, _ = select.select([self.sock, abort], [], [])
            if self.sock not in ready:
                raise Disconnected("the host ended the game before it started")
        sock, addr = self.sock.accept()
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conn = Connection(sock, code, is_host=True)
        conn.peer = addr[0]
        return conn

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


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
    """A ``Table`` with one local player; every other player is on the far end of one of
    ``conns`` (seat -> ``Connection``).

    Only the three message-moving methods differ from ``Table``: my messages are applied
    locally *and* sent to everyone, other players' messages are received and checked
    locally. The host is seat 0."""

    def __init__(self, seat: int, conns: dict[int, Connection], deck_size: int, values: list[int],
                 player_cls=Player):
        n = len(conns) + 1
        if not 0 <= seat < n or sorted(conns) != [i for i in range(n) if i != seat]:
            raise ValueError("need one connection to every other seat")
        _check_values(deck_size, values)
        self.n = n
        self.seat = seat
        self.conns = dict(conns)
        self.deck_size = deck_size
        self.values = list(values)
        self.node = PlayerNode(seat, deck_size, player_cls)
        self.nodes = [self.node]
        self.native = self.node.native
        self.game_id = os.urandom(16).hex()            # only the host's is used

    @classmethod
    def host(cls, code: str, port: int = DEFAULT_PORT, deck_size: int = 8, values: list[int] | None = None,
             players: int = 2, player_cls=Player, listener: Listener | None = None,
             on_join=None) -> "NetworkTable":
        """Wait for ``players - 1`` others to connect, then agree on the game.
        ``on_join(seat)`` is called as each player joins."""
        if players < 2:
            raise ValueError("need at least 2 players")
        values = list(range(deck_size)) if values is None else list(values)
        _check_values(deck_size, values)
        listener = listener or Listener(port)
        conns: dict[int, Connection] = {}
        peers: list[list] = []                          # where joiners 1.. listen: [ip, port]
        try:
            for k in range(1, players):
                while k not in conns:
                    c = listener.accept(code)
                    try:
                        c.send(Msg("hello", 0, {"seat": k, "players": players, "deck": deck_size,
                                                "values": values, "peers": list(peers)}))
                        m = c.recv()
                        lport = m.data.get("port")
                        if m.kind != "joined" or m.sender != k or \
                                (k < players - 1) != (isinstance(lport, int) and 0 < lport < 65536):
                            raise ProtocolError("expected the joiner's reply")
                    except (ConnectionError, ProtocolError, OSError):
                        c.close()                       # wrong code or not a player: wait for another
                        continue
                    conns[k] = c
                    if k < players - 1:
                        peers.append([c.peer, lport])
                    if on_join:
                        on_join(k)
            pending = dict(conns)                       # wait until everyone is connected to everyone
            while pending:
                ready, _, _ = select.select([c.sock for c in pending.values()], [], [])
                for k, c in list(pending.items()):
                    if c.sock in ready:
                        m = c.recv()
                        if m.kind != "meshed" or m.sender != k:
                            raise ProtocolError(f"player {k} could not connect to the others")
                        del pending[k]
            for c in conns.values():
                c.send(Msg("start", 0, {}))
        except BaseException:
            for c in conns.values():
                c.close()
            raise
        finally:
            listener.close()
        return cls(0, conns, deck_size, values, player_cls)

    @classmethod
    def join(cls, address: str, code: str, port: int = DEFAULT_PORT, player_cls=Player,
             listen_port: int | None = None) -> "NetworkTable":
        """Connect to the host, then to every other player, and accept the game the host
        set up. Unless I'm the last seat, I listen for later joiners on ``listen_port``
        (default: ``port + my seat``, or any free port if that one is taken; 0: any)."""
        host_conn = connect(address, code, port)
        conns: dict[int, Connection] = {0: host_conn}
        listener = None
        try:
            hello = host_conn.recv()
            d = hello.data
            if hello.kind != "hello" or hello.sender != 0:
                raise ProtocolError("expected the host's hello")
            seat, n, peers = d["seat"], d["players"], d["peers"]
            if not (isinstance(n, int) and isinstance(seat, int) and 1 <= seat < n) or len(peers) != seat - 1:
                raise ProtocolError("bad hello from the host")
            if seat < n - 1:
                listener = _listen(port + seat if listen_port is None else listen_port)
            host_conn.send(Msg("joined", seat, {"port": listener.port if listener else None}))
            for j, (ip, p) in enumerate(peers, start=1):    # earlier joiners are listening already
                if ip.startswith("127.") or ip == "::1":    # on the host's computer
                    ip = address
                c = connect(ip, code, p)
                c.send(Msg("peer", seat, {}))
                conns[j] = c
            while len(conns) < n - 1:                       # later joiners connect to me
                c = listener.accept(code, abort=host_conn.sock)
                m = c.recv()
                if m.kind != "peer" or not seat < m.sender < n or m.sender in conns:
                    c.close()
                    raise ProtocolError("unexpected connection from another player")
                conns[m.sender] = c
            host_conn.send(Msg("meshed", seat, {}))
            if host_conn.recv().kind != "start":
                raise ProtocolError("expected the host's start")
        except BaseException:
            for c in conns.values():
                c.close()
            raise
        finally:
            if listener:
                listener.close()
        return cls(seat, conns, d["deck"], d["values"], player_cls)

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
        """Only my own player exists here; the other seats are ``None``."""
        return [self.node.player if i == self.seat else None for i in range(self.n)]

    def _send_all(self, m: Msg):
        for c in self.conns.values():
            c.send(m)

    def _recv_from(self, seat: int) -> Msg:
        m = self.conns[seat].recv()
        if m.sender != seat:
            raise CheatDetected(seat, f"sent a message as player {m.sender} out of turn")
        return m

    def _apply(self, m: Msg, fn):
        try:
            fn(m)
        except CheatDetected:
            raise
        except Exception as e:  # a malformed message from another player
            raise CheatDetected(m.sender, f"malformed {m.kind!r} message: {type(e).__name__}: {e}") from None

    def _publish(self, seat: int, make) -> Msg:
        if seat == self.seat:
            m = make(self.node)
            self._send_all(m)
        else:
            m = self._recv_from(seat)
        self._apply(m, self.node.receive)
        return m

    def _send_private(self, seat: int, to: int, make) -> None:
        if seat == self.seat:
            self.conns[to].send(make(self.node))
        elif to == self.seat:
            m = self._recv_from(seat)
            if m.kind != "share":
                raise CheatDetected(seat, f"expected a private share, got {m.kind!r}")
            self._apply(m, self.node.receive_private)

    def _everyone(self, step) -> list:
        return [step(self.node)]

    def sync(self, label: str = ""):
        """Wait until every other player has also got here, and check that we all have the
        same transcript. Steps finish at different times on different computers (e.g. the
        host checks a joiner's shuffle proof while the joiner is already done), so call
        this at the end of a step before timing it. It's a control message only; nothing
        goes into the transcript."""
        head = self.t_log.head
        self._send_all(Msg("sync", self.seat, {"label": label, "head": head}))
        for k in self.conns:
            m = self._recv_from(k)
            if m.kind != "sync" or m.data.get("label") != label:
                raise CheatDetected(k, f"expected sync {label!r}, got {m.kind!r}")
            if m.data.get("head") != head:
                raise CheatDetected(None, f"player {k}'s transcript differs from mine at sync {label!r}: "
                                          "someone sent different messages to different players")

    # ------------------------------------------------------------ stats
    def timing(self) -> tuple[float, float]:
        """(seconds waiting for other players, seconds moving data) so far, all connections."""
        return (sum(c.wait_s for c in self.conns.values()), sum(c.net_s for c in self.conns.values()))

    @property
    def bytes_sent(self) -> int:
        return sum(c.bytes_sent for c in self.conns.values())

    @property
    def bytes_received(self) -> int:
        return sum(c.bytes_received for c in self.conns.values())

    def close(self):
        for c in self.conns.values():
            c.close()


def _check_values(deck_size: int, values: list[int]):
    if len(values) != deck_size or len(set(values)) != deck_size or \
            any(not 0 <= v < MAX_VALUE for v in values):
        raise ValueError("need deck_size distinct card values")


def _listen(port: int) -> Listener:
    try:
        return Listener(port)
    except OSError:
        if port == 0:
            raise
        return Listener(0)
