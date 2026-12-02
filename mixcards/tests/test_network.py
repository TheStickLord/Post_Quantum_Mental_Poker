"""Playing over TCP: message encoding, the encrypted connection, and full two- and
three-player games between NetworkTables connected over localhost (real shuffle proofs,
a few minutes)."""

import importlib.util
import socket
import threading
from pathlib import Path

import pytest

from mixcards import Msg, verify_transcript
from mixcards.net import Connection, Listener, NetworkTable, WrongCode, make_code
from mixcards.protocol import ProtocolError, decode, encode

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("net_high_card", ROOT / "examples" / "net_high_card.py")
net_high_card = importlib.util.module_from_spec(spec)
spec.loader.exec_module(net_high_card)


def run_both(host_fn, join_fn):
    """Run the two sides in threads; return their results (re-raising any error)."""
    return run_all({"host": host_fn, "join": join_fn})


def run_all(fns):
    """Run ``{name: fn}`` in threads; return (results, errors) by name."""
    results, errors = {}, {}

    def wrap(name, fn):
        try:
            results[name] = fn()
        except BaseException as e:  # noqa: BLE001
            errors[name] = e

    threads = [threading.Thread(target=wrap, args=(name, fn)) for name, fn in fns.items()]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=600)
    return results, errors


def connected_pair(host_code, join_code):
    a, b = socket.socketpair()
    res, errs = run_both(lambda: Connection(a, host_code, is_host=True),
                         lambda: Connection(b, join_code, is_host=False))
    assert not errs, errs
    return res["host"], res["join"]


# ----------------------------------------------------------------- encoding

def test_message_roundtrip():
    m = Msg("seen", 1, {"seen": [[3, 7]], "parts": [[b"\x00" * 5, b"proof"]], "x": None, "s": "hi"})
    back = decode(encode(m))
    assert back == m


@pytest.mark.parametrize("raw", [b"", b"\x00\x00\x00\x05{}", b"\x00\x00\x00\x02[]",
                                 encode(Msg("k", 0, {"b": b"xyz"}))[:-1]])
def test_malformed_messages_are_rejected(raw):
    with pytest.raises(ProtocolError):
        decode(raw)


# --------------------------------------------------------------- connection

def test_encrypted_connection_carries_messages():
    code = make_code()
    host, join = connected_pair(code, " " + code.lower() + " ")        # case and spaces don't matter
    big = bytes(range(256)) * 4000
    host.send(Msg("a", 0, {"blob": big}))
    join.send(Msg("b", 1, {"n": 5}))
    assert join.recv().data["blob"] == big
    assert host.recv().data == {"n": 5}


def test_wrong_code_is_refused():
    host, join = connected_pair(make_code(), make_code())
    host.send(Msg("hello", 0, {}))
    with pytest.raises(WrongCode):
        join.recv()


def test_tampered_frame_is_refused():
    code = make_code()
    host, join = connected_pair(code, code)

    class Flip:                          # an attacker in the middle flips one bit
        def __init__(self, sock):
            self.sock = sock

        def sendall(self, data):
            data = bytearray(data)
            data[20] ^= 1
            self.sock.sendall(bytes(data))

    host.sock = Flip(host.sock)
    host.send(Msg("hello", 0, {"x": b"secret"}))
    with pytest.raises(WrongCode):
        join.recv()


def test_frames_cannot_be_replayed():
    code = make_code()
    host, join = connected_pair(code, code)
    sent = []

    class Record:
        def __init__(self, sock):
            self.sock = sock

        def sendall(self, data):
            sent.append(data)
            self.sock.sendall(data)

    host.sock = Record(host.sock)
    host.send(Msg("one", 0, {}))
    assert join.recv().kind == "one"
    host.sock.sock.sendall(sent[0])      # the same frame again
    with pytest.raises(WrongCode):
        join.recv()


# --------------------------------------------------------------- full game

def test_game_codes_are_four_letters():
    from mixcards.net import check_code
    codes = {make_code() for _ in range(200)}
    assert all(len(c) == 4 and c.isalpha() and c.isupper() for c in codes) and len(codes) > 150
    assert check_code(" qfxk ") == "QFXK"
    for bad in ["QFX", "QFXKA", "QF1K", "QF-K", ""]:
        with pytest.raises(ValueError):
            check_code(bad)


def test_full_game_over_tcp():
    code = make_code()
    listener = Listener(port=0)
    quiet = lambda *a, **k: None  # noqa: E731

    def host():
        tb = NetworkTable.host(code, listener=listener, deck_size=4, values=[1, 2, 3, 4])
        try:
            return tb, net_high_card.play(tb, out=quiet)
        finally:
            tb.close()

    def join():
        tb = NetworkTable.join("127.0.0.1", code, port=listener.port)
        try:
            return tb, net_high_card.play(tb, out=quiet)
        finally:
            tb.close()

    res, errs = run_both(host, join)
    assert not errs, errs
    (ta, shown_a), (tb_, shown_b) = res["host"], res["join"]

    assert shown_a == shown_b and sorted(shown_a.values()) != []        # both saw the same reveals
    assert [e.hash for e in ta.t_log.events] == [e.hash for e in tb_.t_log.events]
    for t in (ta, tb_):
        r = verify_transcript(t.t_log)
        assert r.ok and not r.warnings and r.checked["shuffle proof"] == 2, r.summary()
    # each side only ever had its own secrets
    assert ta.players[1] is None and tb_.players[0] is None
    assert ta.player.key[1] != tb_.player.key[1]
    assert ta.bytes_sent > 1_000_000 and ta.bytes_received > 1_000_000   # shuffle proofs crossed the wire


def test_three_player_game_over_tcp():
    code = make_code()
    listener = Listener(port=0)
    quiet = lambda *a, **k: None  # noqa: E731

    def game(start):
        def run():
            tb = start()
            try:
                return tb, net_high_card.play(tb, out=quiet)
            finally:
                tb.close()
        return run

    joined = threading.Event()
    host = game(lambda: NetworkTable.host(code, listener=listener, deck_size=4, values=[1, 2, 3, 4],
                                          players=3, on_join=lambda k: joined.set()))

    def join(wait=None):
        def start():
            if wait:
                wait.wait(60)                       # join in order: seat 1, then seat 2
            return NetworkTable.join("127.0.0.1", code, port=listener.port, listen_port=0)
        return game(start)

    res, errs = run_all({"host": host, "first": join(), "second": join(joined)})
    assert not errs, errs
    tables = [res[k][0] for k in ("host", "first", "second")]
    assert sorted(t.seat for t in tables) == [0, 1, 2] and all(t.n == 3 for t in tables)
    shown = [res[k][1] for k in ("host", "first", "second")]
    assert shown[0] == shown[1] == shown[2] and len(shown[0]) == 3
    assert len({tuple(e.hash for e in t.t_log.events) for t in tables}) == 1
    for t in tables:
        r = verify_transcript(t.t_log)
        assert r.ok and not r.warnings and r.checked["shuffle proof"] == 3, r.summary()
        assert [p is not None for p in t.players] == [i == t.seat for i in range(3)]
