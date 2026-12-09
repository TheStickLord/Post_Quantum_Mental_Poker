"""One player's side of a game: their secrets, the messages they send, and the checks
they run on everyone else's messages. No networking in here.

A ``PlayerNode`` only does two things:

* ``make_*`` methods build *this* player's next message (a ``Msg``);
* ``receive`` / ``receive_private`` take a message from anyone (including itself),
  check it, append the resulting event to this player's own transcript, and apply it to
  this player's own ``GameState``. ``finish_*`` methods do steps every player computes
  locally, without a message.

So the same node works whether the other players are in this process (``table.Table``)
or on the other end of a TCP connection: something else carries the messages. Every
player ends up with an identical transcript, because every honest node turns the same
messages into the same events. Anything wrong (a bad proof, a false claim) is logged as
evidence and raises ``CheatDetected``.

Messages
--------
``Msg(kind, sender, data)``; ``data`` holds ints, strings, lists and ``bytes``. Everything
is broadcast to all players except ``share`` messages for a draw, which go only to the
drawer.

    game          host -> all   game id, seats, deck size, card values
    seed_commit   each -> all   hash of a random seed
    seed_reveal   each -> all   the seed
    key           each -> all   public key + proof that its secret is short
    shuffle       each -> all   shuffled deck + ilmx shuffle proof (in seat order)
    share         each -> all   (reveal) partial decryption + proof
    share         each -> drawer (draw) partial decryption + proof, privately
    draw          drawer -> all  the draw record: hashes of the shares received
    claim         owner -> all   "this hand card I'm revealing is <value>"
    partial_rejected drawer -> all  evidence that a private share was bad
    seen          each -> all   (end) what I drew, with the private shares as proof
    secret        each -> all   (end) my secret key, for the exact audit
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from .cards import encode_card
from .native import Native, load
from .state import GameState
from .transcript import Transcript, h

END_KINDS = ("reveal_seen", "reveal_secret", "end")   # problems here are reported, not raised


class CheatDetected(Exception):
    def __init__(self, player: int | None, reason: str):
        super().__init__(f"player {player}: {reason}")
        self.player, self.reason = player, reason


@dataclass
class Msg:
    kind: str
    sender: int
    data: dict


# ---------------------------------------------------------------------- player

@dataclass
class Player:
    """One participant's secrets and cryptography. Subclass and override methods to
    simulate cheating."""

    idx: int
    native: Native
    key: tuple[bytes, bytes, bytes] = (b"", b"", b"")           # (b, s, e): public b, secret s, e
    hand: dict[int, int] = field(default_factory=dict)       # card id -> value, cards in my hand
    seen: list[tuple[int, int, int]] = field(default_factory=list)      # (event seq, card, value)
    private_parts: dict[int, list] = field(default_factory=dict)        # event seq -> shares

    def seed_commit(self) -> str:
        self._r = os.urandom(64)
        return h(self._r)

    def seed_reveal(self) -> bytes:
        return self._r

    def keygen(self, seed_a: bytes, ctx: bytes) -> tuple[bytes, bytes]:
        """Make my key pair. Returns (public b, proof that its secret is short)."""
        self.key = self.native.keygen_contrib(seed_a)
        b, s, e = self.key
        return b, self.native.prove_key(seed_a, b, s, e, ctx)

    def shuffle(self, pk: bytes, deck: bytes, ctx: bytes) -> tuple[bytes, bytes]:
        out, proof, _perm = self.native.shuffle_prove(pk, deck, ctx)
        return out, proof

    def partial(self, seed_a: bytes, ct: bytes, ctx: bytes) -> tuple[bytes, bytes]:
        """My partial decryption of ``ct`` and its proof."""
        b, s, e = self.key
        return self.native.partial_decrypt(seed_a, b, s, e, ct, ctx, 0)


# ------------------------------------------------------------------------ node

class PlayerNode:
    def __init__(self, seat: int, deck_size: int, player_cls=Player):
        self.seat = seat
        self.native = load(deck_size)
        self.player: Player = player_cls(seat, self.native)
        self.log = Transcript()                 # my copy of the shared transcript
        self.state = GameState(self.log)        # my copy of the public state
        self.shares: dict[int, dict[int, tuple[bytes, bytes]]] = {}   # card -> who -> (d, proof)
        self.claims: dict[int, int] = {}        # card -> value its owner claims
        self.evidence: Msg | None = None        # a bad private share I received, to publish
        self.sent: dict[int, tuple[str, str]] = {}   # card -> hashes of the draw share I sent

    # --------------------------------------------------------- basics
    @property
    def next_seq(self) -> int:
        """Index of the next event; shares for a draw/reveal are bound to it."""
        return len(self.log.events)

    def _append(self, kind: str, player, blame, **data):
        """Append an event to my transcript, apply it, and raise if it shows cheating."""
        n_err, n_cheat = len(self.state.r.errors), len(self.state.r.cheaters)
        self.state.apply(self.log.add(kind, player, **data))
        if kind in END_KINDS:
            return
        if len(self.state.r.cheaters) > n_cheat:
            who, why = self.state.r.cheaters[n_cheat]
            raise CheatDetected(who, why)
        if len(self.state.r.errors) > n_err:
            who, why = self.state.r.errors[n_err]
            raise CheatDetected(blame if who is None else who, why)

    def _put(self, data: bytes) -> str:
        return self.log.put(data)

    # ----------------------------------------------- my messages: setup
    def make_game(self, game_id: str, seats: int, values: list[int]) -> Msg:
        return Msg("game", self.seat, {"game_id": game_id, "seats": seats,
                                       "deck": self.native.sizes.deck, "values": list(values)})

    def make_seed_commit(self) -> Msg:
        return Msg("seed_commit", self.seat, {"commit": self.player.seed_commit()})

    def make_seed_reveal(self) -> Msg:
        return Msg("seed_reveal", self.seat, {"r": self.player.seed_reveal()})

    def make_key(self) -> Msg:
        b, proof = self.player.keygen(self.state.seed_a, self.state.ctx("key", self.seat))
        return Msg("key", self.seat, {"b": b, "proof": proof})

    def finish_setup(self):
        """Joint key and starting deck: every player computes them locally."""
        st = self.state
        self._append("joint_key", None, None, pk=self._put(self.native.combine_pk(st.seed_a, st.keys)))
        cts = [self.native.encode_trivial(encode_card(v)) for v in st.values]
        self._append("deck", None, None, deck=self._put(b"".join(cts)))

    # --------------------------------------------- my messages: play
    def make_shuffle(self) -> Msg:
        st = self.state
        out, proof = self.player.shuffle(st.pk, b"".join(st.cts), st.ctx("shuffle", self.seat))
        return Msg("shuffle", self.seat, {"deck": out, "proof": proof})

    def make_share(self, card: int, purpose: str) -> Msg:
        """My partial decryption of ``card``, bound to the event the draw/reveal will be."""
        st = self.state
        ctx = st.share_ctx(purpose, self.next_seq, card, self.seat)
        d, proof = self.player.partial(st.seed_a, st.cts[card], ctx)
        if purpose == "draw":
            self.sent[card] = (h(d), h(proof))
        return Msg("share", self.seat, {"purpose": purpose, "card": card, "d": d, "proof": proof})

    def make_claim(self, card: int) -> Msg:
        return Msg("claim", self.seat, {"card": card, "value": self.player.hand[card]})

    def make_draw_record(self, card: int) -> Msg:
        """As the drawer, after every other player's share arrived: combine them, learn the
        card, and publish the record (or evidence of a bad share)."""
        if self.evidence is not None:
            ev, self.evidence = self.evidence, None
            return ev
        st, seq = self.state, self.next_seq
        mine = self.make_share(card, "draw").data
        got = dict(self.shares.pop(card, {}))
        got[self.seat] = (mine["d"], mine["proof"])
        if sorted(got) != list(range(st.seats)):
            raise CheatDetected(None, f"draw of card {card}: shares missing from {sorted(set(range(st.seats)) - set(got))}")
        parts = [(w, *got[w]) for w in sorted(got)]
        value = st.combine(card, [d for _, d, _ in parts])
        p = self.player
        p.hand[card] = value
        p.seen.append((seq, card, value))
        p.private_parts[seq] = parts
        return Msg("draw", self.seat, {"card": card, "partials": [[w, h(d), h(pr)] for w, d, pr in parts]})

    # ---------------------------------------------- my messages: end
    def make_seen(self) -> Msg:
        p = self.player
        return Msg("seen", self.seat, {"seen": [[seq, value] for seq, _, value in p.seen],
                                       "parts": [[d, pr] for parts in p.private_parts.values()
                                                 for _, d, pr in parts]})

    def make_secret(self) -> Msg:
        _, s, e = self.player.key
        return Msg("secret", self.seat, {"s": s, "e": e})

    # ------------------------------------------------ receiving messages
    def receive(self, m: Msg):
        """A broadcast message (from anyone, including myself)."""
        getattr(self, "_on_" + m.kind)(m, **m.data)

    def receive_private(self, m: Msg):
        """A share sent only to me, for a card I'm drawing. A bad one becomes evidence
        that my next message (``make_draw_record``) publishes."""
        assert m.kind == "share" and m.data["purpose"] == "draw"
        d = m.data
        ok = self.state.share_ok("draw", self.next_seq, d["card"], m.sender, d["d"], d["proof"])
        if not ok and self.evidence is None:
            self.evidence = Msg("partial_rejected", self.seat, {
                "who": m.sender, "purpose": "draw", "card": d["card"], "d": d["d"], "proof": d["proof"],
                "reason": f"bad partial decryption on card {d['card']}"})
        self.shares.setdefault(d["card"], {})[m.sender] = (d["d"], d["proof"])

    def _on_game(self, m, game_id, seats, deck, values):
        self._append("game", None, m.sender, game_id=game_id, seats=seats, deck=deck, values=values)

    def _on_seed_commit(self, m, commit):
        self._append("seed_commit", m.sender, m.sender, commit=commit)

    def _on_seed_reveal(self, m, r):
        self._append("seed_reveal", m.sender, m.sender, r=r.hex())

    def _on_key(self, m, b, proof):
        kind, extra = ("key", {}) if self.state.key_ok(m.sender, b, proof) else \
            ("key_rejected", {"reason": "bad key proof"})
        self._append(kind, m.sender, m.sender, b=self._put(b), proof=self._put(proof), **extra)

    def _on_shuffle(self, m, deck, proof):
        kind, extra = ("shuffle", {}) if self.state.shuffle_ok(m.sender, deck, proof) else \
            ("shuffle_rejected", {"reason": "shuffle proof rejected"})
        self._append(kind, m.sender, m.sender, deck=self._put(deck), proof=self._put(proof), **extra)

    def _on_share(self, m, purpose, card, d, proof):
        """A public share (for a reveal). A bad one is logged as evidence."""
        if not self.state.share_ok(purpose, self.next_seq, card, m.sender, d, proof):
            self._append("partial_rejected", m.sender, m.sender, purpose=purpose, pos=card,
                         d=self._put(d), proof=self._put(proof), reason=f"bad partial decryption on card {card}")
        self.shares.setdefault(card, {})[m.sender] = (d, proof)

    def _on_claim(self, m, card, value):
        self.claims[card] = value

    def _on_partial_rejected(self, m, who, purpose, card, d, proof, reason):
        self.shares.pop(card, None)
        self._append("partial_rejected", who, m.sender, purpose=purpose, pos=card,
                     d=self._put(d), proof=self._put(proof), reason=reason)

    def _on_draw(self, m, card, partials):
        self.shares.pop(card, None)
        self._append("draw", m.sender, m.sender, pos=card, partials=partials)
        mine = self.sent.pop(card, None)
        if mine is not None and m.sender != self.seat:
            if [list(mine)] != [p[1:] for p in partials if p[0] == self.seat]:
                raise CheatDetected(m.sender, f"draw record for card {card} misreports my share")

    def _on_seen(self, m, seen, parts):
        for d, pr in parts:
            self._put(d), self._put(pr)
        self._append("reveal_seen", m.sender, m.sender, seen=seen)

    def _on_secret(self, m, s, e):
        self._append("reveal_secret", m.sender, m.sender, s=self._put(s), e=self._put(e))

    # ------------------------------------------- local steps (no message)
    def finish_reveal(self, card: int) -> int:
        """Every share for ``card`` arrived: combine them and log the reveal."""
        st = self.state
        got = self.shares.pop(card, {})
        if sorted(got) != list(range(st.seats)):
            raise CheatDetected(None, f"reveal of card {card}: shares missing from {sorted(set(range(st.seats)) - set(got))}")
        parts = [(w, *got[w]) for w in sorted(got)]
        value = st.combine(card, [d for _, d, _ in parts])
        zone = st.zone_of.get(card, "")
        owner = int(zone[5:]) if zone.startswith("hand:") else None
        claimed = self.claims.pop(card, None) if owner is not None else None
        if owner == self.seat:
            self.player.hand.pop(card, None)
        self._append("reveal", owner, owner, pos=card, value=value, claimed=claimed,
                     partials=[[w, self._put(d), self._put(pr)] for w, d, pr in parts])
        return value

    def finish_end(self):
        self._append("end", None, None)
