"""High Card for two computers over TCP.

One player hosts, the other joins. Everyone shuffles, both draw one card in secret, both
reveal, highest card wins. Each side checks every proof itself, then the whole game is
re-verified and the transcript saved.

On the host's computer:
    python examples/net_high_card.py host                 # prints this computer's IP and a game code
    python examples/net_high_card.py host --deck 52       # 52 cards (much bigger shuffle proofs)

On the other player's computer:
    python examples/net_high_card.py join 192.168.1.20    # then type the game code

Both computers need mixcards built (python native/build.py). The host may have to allow
the port (default 5151) through the firewall. Over the internet (not the same Wi-Fi), the
host needs a reachable address, e.g. a VPN such as Tailscale, or a forwarded port.
"""

import argparse
import sys
import time
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mixcards import CheatDetected, verify_transcript  # noqa: E402
from mixcards.net import DEFAULT_PORT, NetworkTable, check_code, local_addresses, make_code  # noqa: E402

TIMES: list[tuple[str, float, float | None, float | None]] = []   # label, total, waiting, network


@contextmanager
def timed(label: str, tb: NetworkTable | None = None):
    """Time one step. With ``tb``, the step ends only when *both* computers have finished
    it (``tb.sync``), so both report the same total, split into:
      me       my own work (proving, checking proofs, encryption)
      waiting  waiting for the other player to finish their part
      network  sending and receiving data"""
    t0 = time.perf_counter()
    w0, n0 = tb.conn.timing() if tb else (0.0, 0.0)
    yield
    if tb:
        tb.sync(label)
    dt = time.perf_counter() - t0
    if tb:
        w1, n1 = tb.conn.timing()
        wait, net = w1 - w0, n1 - n0
        TIMES.append((label, dt, wait, net))
        print(f"  [{dt:7.2f} s] {label}   (me {dt - wait - net:.2f} s, waiting {wait:.2f} s, "
              f"network {net:.2f} s)", flush=True)
    else:
        TIMES.append((label, dt, None, None))
        print(f"  [{dt:7.2f} s] {label}", flush=True)


def play(tb: NetworkTable, out=print) -> dict:
    """The game itself. Both computers run exactly this, in lockstep."""
    me = tb.seat
    with timed("setup: seeds, both keys + key proofs", tb):
        tb.setup()
    with timed("shuffle: both players shuffle + prove; each checks the other's proof", tb):
        tb.shuffle()

    with timed("draw: one card each (shares sent privately to the drawer)", tb):
        for p in range(tb.n):
            tb.draw(p)
    [mine] = tb.hand(me)
    out(f"you (player {me}) secretly hold {tb.player.hand[mine]}")

    shown = {}
    with timed("reveal: both cards", tb):
        for p in range(tb.n):
            [card] = tb.hand(p)                     # card ids are public; values are not
            shown[p] = tb.reveal(card)
    out(f"revealed: {shown}")
    best = max(shown.values())
    winners = [p for p, v in shown.items() if v == best]
    out("you win!" if winners == [me] else f"player {winners[0]} wins" if len(winners) == 1 else "tie")

    with timed("end: publish what was drawn + secret keys", tb):
        tb.end()
    return shown


def main(argv=None):
    ap = argparse.ArgumentParser(description="High Card over TCP for two players.")
    sub = ap.add_subparsers(dest="role", required=True)
    h = sub.add_parser("host", help="host the game and wait for the other player")
    h.add_argument("--deck", type=int, default=8, choices=[4, 8, 16, 32, 48, 52])
    h.add_argument("--port", type=int, default=DEFAULT_PORT)
    h.add_argument("--code", help="use this 4-letter game code instead of a random one")
    j = sub.add_parser("join", help="join a game hosted on another computer")
    j.add_argument("address", help="the host's IP address")
    j.add_argument("--port", type=int, default=DEFAULT_PORT)
    j.add_argument("--code", help="the 4-letter game code (asked for if not given)")
    args = ap.parse_args(argv)

    if args.role == "host":
        code = check_code(args.code) if args.code else make_code()
        values = list(range(1, args.deck + 1))
        print(f"hosting High Card ({args.deck} cards) on port {args.port}")
        print(f"tell the other player:  address {' or '.join(local_addresses())}   game code {code}")
        print("waiting for them to join ...", flush=True)
        with timed("waiting for the other player"):
            tb = NetworkTable.host(code, port=args.port, deck_size=args.deck, values=values)
    else:
        code = args.code
        while code is None:
            try:
                code = check_code(input("game code (4 letters): "))
            except ValueError as e:
                print(e)
        code = check_code(code)
        with timed(f"connect to {args.address}:{args.port}"):
            tb = NetworkTable.join(args.address, code, port=args.port)
    print(f"connected: you are player {tb.seat} of 2, {tb.deck_size} cards")

    try:
        play(tb)
    except CheatDetected as c:
        print(f"CHEATING DETECTED: {c}")
    except ConnectionError as e:
        print(f"connection problem: {e}")
    finally:
        tb.close()

    with timed("verify: recheck the whole transcript, every proof"):
        report = verify_transcript(tb.t_log)
    print(report.summary())
    path = f"high_card_player{tb.seat}.mxt"
    tb.t_log.save(path)
    print(f"saved the transcript to {path}  (check it any time: python -m mixcards verify {path})")

    print(f"\ntiming (player {tb.seat}, {tb.deck_size} cards). Steps end when both players are done,")
    print("so 'total' matches on both computers; 'me' is this computer's own work.")
    print(f"  {'total':>8} {'me':>8} {'waiting':>8} {'network':>8}")
    sums = [0.0, 0.0, 0.0, 0.0]
    for label, dt, wait, net in TIMES:
        if wait is None:                            # a step on this computer alone
            if label.startswith("waiting for"):    # the host waiting for the other player to join
                wait, net = dt, 0.0
            else:
                wait, net = 0.0, 0.0
        row = [dt, dt - wait - net, wait, net]
        sums = [a + b for a, b in zip(sums, row)]
        print("  " + " ".join(f"{x:7.2f}s" for x in row) + f"  {label}")
    print("  " + " ".join(f"{x:7.2f}s" for x in sums) + "  total")
    mb = lambda n: n / 1e6  # noqa: E731
    print(f"network: sent {mb(tb.conn.bytes_sent):.1f} MB, received {mb(tb.conn.bytes_received):.1f} MB")


if __name__ == "__main__":
    main()
