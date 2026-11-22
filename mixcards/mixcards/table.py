"""A card table run in one process: t-of-n key generation, shuffling, group decryption,
and card-game primitives built on them.

Every player is simulated here, so "broadcast" means appending to the transcript and
"private delivery" means a direct method call. Proof checks are deterministic, so the
table verifies each public proof once on behalf of all players. Everything public goes
into the transcript, so ``verifier.verify_transcript`` can recheck the game alone.

Cards and zones
---------------
Every card is a ciphertext with a fixed id (an int). It sits in exactly one zone:

    "pile:<name>"   a shuffled, face-down draw pile, top first ("pile:deck" to start)
    "hand:<i>"      player i's hand
    "table"         played cards, face up or face down
    "discard"       the discard pile (last = top)
    "burned"        cards removed unseen
    "void"          padding dummies that were drawn and thrown away

Primitives (all proofs are checked as they happen and logged for the verifier):

    shuffle_all(pile)              every active player shuffles the pile and proves it
    deal(p, n, pile)               draw n cards privately to player p
    deal_public(n, pile, to)       draw n cards face up (to "table" or "discard")
    burn(n, pile, to)              move n top cards away unseen ("burned", or face down to "table")
    show(p, card)                  p reveals a hand card to everyone (it stays in hand)
    reveal_to(p, card, viewers)    p reveals a hand card privately to some players
    give(p, card, to)              p passes a hand card to another player
    play(p, card, face_up, to)     p moves a hand card to "table"/"discard", face up or down
    discard(p, card, face_up)      shorthand for play(..., to="discard")
    flip(card)                     reveal a face-down card that is not in a hand
    reshuffle(into, sources)       gather cards (e.g. the discard pile) back into a draw pile

ilmx shuffles exactly ``deck_size`` ciphertexts, so ``reshuffle`` pads a smaller pile
with publicly known *dummy* cards. A drawn dummy is opened publicly and thrown away
(zone "void"), and the draw continues. That only reveals where a dummy was, never a real
card.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field

from .cards import BadCard, decode_card, encode_card
from .native import Native, load, piece_bits
from .sharing import NotEnoughPlayers, ReplicatedScheme
from .transcript import Transcript, h

DUMMY_BASE = 0xFF00          # card values >= this are padding dummies
DUMMY_CLAIM = -1             # "I claim this card is a dummy"
PUBLIC_ZONES = ("table", "discard", "burned")


def is_dummy(value: int) -> bool:
    return value >= DUMMY_BASE


class CheatDetected(Exception):
    def __init__(self, player: int, reason: str):
        super().__init__(f"player {player}: {reason}")
        self.player, self.reason = player, reason


class RuleError(Exception):
    """A request that breaks the table's rules (not cheating, nothing was logged)."""


def game_ctx(game_id: str, *parts) -> bytes:
    """Context string every proof is bound to. Shared with the verifier."""
    return ("mixcards|" + game_id + "|" + "|".join(map(str, parts))).encode()


def derive_seed_a(game_id: str, reveals: list[bytes], size: int) -> bytes:
    sh = hashlib.shake_256(b"mixcards-seed|" + game_id.encode())
    for r in reveals:
        sh.update(r)
    return sh.digest(size)


# ---------------------------------------------------------------------- player

@dataclass
class Player:
    """One participant. Subclass and override methods to simulate cheating."""

    idx: int
    native: Native
    scheme: ReplicatedScheme
    contribs: dict[int, tuple[bytes, bytes, bytes]] = field(default_factory=dict)  # k -> (b, s, e)
    received: dict[int, dict[int, tuple[bytes, bytes]]] = field(default_factory=dict)  # k -> dealer -> (s, e)
    pieces: dict[int, tuple[bytes, bytes]] = field(default_factory=dict)  # k -> (s_T, e_T)
    hand: dict[int, int] = field(default_factory=dict)       # card id -> value, cards in my hand
    facedown: dict[int, int] = field(default_factory=dict)   # card id -> value, my face-down plays
    seen: list[tuple[int, int, int]] = field(default_factory=list)      # (event seq, card, value)
    private_parts: dict[int, list] = field(default_factory=dict)        # event seq -> partials

    def reset_keys(self, scheme: ReplicatedScheme):
        self.scheme = scheme
        self.contribs, self.received, self.pieces = {}, {}, {}

    # --- seed
    def seed_commit(self) -> str:
        self._r = os.urandom(64)
        return h(self._r)

    def seed_reveal(self) -> bytes:
        return self._r

    # --- key generation
    def contribute(self, seed_a: bytes, ctx_for) -> dict[int, tuple[bytes, bytes]]:
        """One ternary contribution per piece. Returns k -> (b, proof)."""
        out = {}
        for k in range(len(self.scheme)):
            b, s, e = self.native.keygen_contrib(seed_a)
            self.contribs[k] = (b, s, e)
            out[k] = (b, self.native.prove_key(seed_a, b, s, e, ctx_for(self.idx, k)))
        return out

    def deliver(self, k: int, to: int) -> tuple[bytes, bytes]:
        """Private message to holder ``to``: my contribution to piece k."""
        _, s, e = self.contribs[k]
        return s, e

    def answer_complaint(self, k: int) -> tuple[bytes, bytes]:
        """Publish my contribution to piece k after a holder complained."""
        _, s, e = self.contribs[k]
        return s, e

    def receive(self, k: int, dealer: int, s: bytes, e: bytes, b_pub: bytes, seed_a: bytes) -> bool:
        if not self.native.check_key(seed_a, b_pub, s, e, 0):
            return False
        self.received.setdefault(k, {})[dealer] = (s, e)
        return True

    def assemble(self):
        for k in self.scheme.held_by(self.idx):
            got = self.received[k]
            assert sorted(got) == self.scheme.members, f"piece {k} incomplete"
            self.pieces[k] = (self.native.poly_sum([got[i][0] for i in sorted(got)]),
                              self.native.poly_sum([got[i][1] for i in sorted(got)]))
        self.received.clear()

    # --- shuffle
    def shuffle(self, pk: bytes, deck: bytes, ctx: bytes) -> tuple[bytes, bytes]:
        out, proof, _perm = self.native.shuffle_prove(pk, deck, ctx)
        return out, proof

    # --- partial decryption
    def partial(self, k: int, b_piece: bytes, seed_a: bytes, ct: bytes, ctx: bytes) -> tuple[bytes, bytes]:
        s, e = self.pieces[k]
        return self.native.partial_decrypt(seed_a, b_piece, s, e, ct, ctx, piece_bits(self.scheme.n))

    # --- decisions a cheater might fake
    def claim_dummy(self, card: int, value: int) -> bool:
        """After a private draw: is this a padding dummy I must throw away?"""
        return is_dummy(value)


# ----------------------------------------------------------------------- table

class Table:
    def __init__(self, players: int, threshold: int | None = None, deck_size: int = 8,
                 values: list[int] | None = None, player_cls=None, verify_shuffles: bool = True):
        # verify_shuffles=False is for fast tests and demos only (see mixcards.testing); it is insecure.
        self.verify_shuffles = verify_shuffles
        self.n = players
        self.t = players if threshold is None else threshold
        self.scheme = ReplicatedScheme(self.n, self.t)
        self.native = load(deck_size)
        self.deck_size = deck_size
        self.values = list(range(deck_size)) if values is None else list(values)
        if len(self.values) != deck_size or len(set(self.values)) != deck_size:
            raise ValueError("need deck_size distinct card values")
        if any(not 0 <= v < DUMMY_BASE for v in self.values):
            raise ValueError(f"card values must be in [0, {DUMMY_BASE})")
        cls = player_cls or {}
        self.players = [(cls.get(i, Player) if isinstance(cls, dict) else cls)(i, self.native, self.scheme)
                        for i in range(players)]
        self.active = set(range(players))
        self.disqualified: list[int] = []
        self.attempt = 0
        self.game_id = os.urandom(16).hex()
        self.t_log = Transcript()
        self.seed_a = b""
        self.piece_keys: list[bytes] = []
        self.pk = b""
        # cards
        self.cts: list[bytes] = []                 # card id -> current ciphertext
        self.zones: dict[str, list[int]] = {}      # zone -> card ids (piles: top first)
        self.zone_of: dict[int, str] = {}          # card id -> zone
        self.face: dict[int, int] = {}             # card id -> publicly known value
        self.facedown_owner: dict[int, int] = {}   # face-down card id -> who played it
        self.rounds: dict[str, dict] = {}          # pile -> {"round", "shufflers", "drawn"}
        self.ended = False

    # --------------------------------------------------------------- basics
    @property
    def members(self) -> list[int]:
        return self.scheme.members

    @property
    def bits(self) -> int:
        return piece_bits(self.scheme.n)

    @property
    def shuffled_by(self) -> list[int]:
        """Who has shuffled the main deck in its current round."""
        return list(self.rounds.get("deck", {}).get("shufflers", []))

    def ctx(self, *parts) -> bytes:
        return game_ctx(self.game_id, *parts)

    def zone(self, name: str) -> list[int]:
        """Card ids in a zone, in order (copy)."""
        return list(self.zones.get(name, []))

    def hand(self, player: int) -> list[int]:
        return self.zone(f"hand:{player}")

    def pile(self, name: str = "deck") -> list[int]:
        return self.zone(f"pile:{name}")

    def _move(self, card: int, to: str):
        self.zones[self.zone_of[card]].remove(card)
        self.zones.setdefault(to, []).append(card)
        self.zone_of[card] = to

    def _split(self, data: bytes) -> list[bytes]:
        ct = self.native.sizes.ct
        return [data[j * ct:(j + 1) * ct] for j in range(self.deck_size)]

    def _seq(self) -> int:
        return len(self.t_log.events)

    def _reject(self, player: int, reason: str, kind: str, **evidence):
        """Log public evidence of cheating, then stop."""
        self.t_log.add(kind, player, reason=reason, **evidence)
        raise CheatDetected(player, reason)

    def _check_open(self):
        if self.ended:
            raise RuleError("game is over")

    def _need_active(self, player: int):
        if player not in self.active:
            raise RuleError(f"player {player} is not active")

    def _need_in_hand(self, player: int, card: int):
        self._need_active(player)
        if self.zone_of.get(card) != f"hand:{player}":
            raise RuleError(f"card {card} is not in player {player}'s hand")

    # ---------------------------------------------------------------- setup
    def setup(self):
        log = self.t_log
        log.add("game", None, game_id=self.game_id, seats=self.n, t=self.t,
                deck=self.deck_size, values=self.values, dummy_base=DUMMY_BASE)

        # 1. shared randomness for the public ring element a
        commits = {p.idx: p.seed_commit() for p in self.players}
        for i, c in commits.items():
            log.add("seed_commit", i, commit=c)
        reveals = []
        for p in self.players:
            r = p.seed_reveal()
            log.add("seed_reveal", p.idx, r=r.hex())
            if h(r) != commits[p.idx]:
                raise CheatDetected(p.idx, "seed reveal does not match commitment")
            reveals.append(r)
        self.seed_a = derive_seed_a(self.game_id, reveals, self.native.sizes.seed)

        # 2. key generation; a disqualified player is dropped and the DKG restarts
        while True:
            try:
                self._dkg()
                break
            except CheatDetected as c:
                self.disqualified.append(c.player)
                self.active.discard(c.player)
                remaining = [m for m in self.members if m != c.player]
                if len(remaining) < self.t:
                    raise NotEnoughPlayers(f"only {len(remaining)} players left after "
                                           f"disqualifying {c.player}; threshold is {self.t}") from c
                self.scheme = ReplicatedScheme(remaining, self.t)
                self.attempt += 1

        # 3. publicly recomputable starting deck (0, encode(card)), cards 0..deck_size-1
        self.cts = [self.native.encode_trivial(encode_card(v)) for v in self.values]
        self.zones = {"pile:deck": list(range(self.deck_size))}
        self.zone_of = {c: "pile:deck" for c in range(self.deck_size)}
        self.rounds["deck"] = {"round": 0, "shufflers": [], "drawn": False}
        log.add("deck", None, deck=log.put(b"".join(self.cts)))

    def _dkg(self):
        log, sc, a = self.t_log, self.scheme, self.attempt
        for m in sc.members:
            self.players[m].reset_keys(sc)
        log.add("dkg_start", None, attempt=a, members=sc.members, pieces=len(sc))
        ctx_for = lambda i, k: self.ctx("contrib", a, i, k)  # noqa: E731

        # public contributions b_{i,k} with proofs of short secrets
        pub: dict[int, dict[int, bytes]] = {}
        for i in sc.members:
            out = self.players[i].contribute(self.seed_a, ctx_for)
            for k, (b, proof) in sorted(out.items()):
                log.add("contrib", i, attempt=a, piece=k, b=log.put(b), proof=log.put(proof))
            if sorted(out) != list(range(len(sc))):
                self._reject(i, "wrong set of contributions", "disqualify", attempt=a, piece=-1)
            for k, (b, proof) in sorted(out.items()):
                if not self.native.verify_key(self.seed_a, b, ctx_for(i, k), proof, 0):
                    self._reject(i, f"bad key proof for piece {sc.label(k)}", "disqualify",
                                 attempt=a, piece=k)
            pub[i] = {k: b for k, (b, _) in out.items()}

        # private delivery to holders, with public complaints
        for i in sc.members:
            dealer = self.players[i]
            for k in range(len(sc)):
                for hh in sc.holders(k):
                    holder = self.players[hh]
                    s, e = dealer.deliver(k, hh)
                    if holder.receive(k, i, s, e, pub[i][k], self.seed_a):
                        continue
                    log.add("complaint", hh, attempt=a, dealer=i, piece=k)
                    s, e = dealer.answer_complaint(k)
                    log.add("complaint_answer", i, attempt=a, piece=k, s=log.put(s), e=log.put(e))
                    if not self.native.check_key(self.seed_a, pub[i][k], s, e, 0):
                        self._reject(i, f"contribution to piece {sc.label(k)} does not match its "
                                        "public key", "disqualify", attempt=a, piece=k)
                    holder.receive(k, i, s, e, pub[i][k], self.seed_a)

        # combine
        for m in sc.members:
            self.players[m].assemble()
        self.piece_keys = [self.native.poly_sum([pub[i][k] for i in sc.members]) for k in range(len(sc))]
        self.pk = self.native.combine_pk(self.seed_a, self.piece_keys)
        log.add("joint_key", None, attempt=a, piece_keys=[log.put(b) for b in self.piece_keys],
                pk=log.put(self.pk))

    # -------------------------------------------------------------- shuffle
    def shuffle_all(self, pile: str = "deck"):
        for i in sorted(self.active):
            if i not in self.rounds[pile]["shufflers"]:
                self.shuffle_one(i, pile)

    def shuffle_one(self, i: int, pile: str = "deck"):
        self._check_open()
        self._need_active(i)
        r = self.rounds.get(pile)
        if r is None:
            raise RuleError(f"no pile {pile!r}")
        if r["drawn"]:
            raise RuleError(f"cannot shuffle pile {pile!r} after drawing from it; use reshuffle()")
        if i in r["shufflers"]:
            raise RuleError(f"player {i} already shuffled pile {pile!r} this round")
        turn = len(r["shufflers"])
        ctx = self.ctx("shuffle", pile, r["round"], turn, i)
        ids = self.zones[f"pile:{pile}"]
        deck_in = b"".join(self.cts[c] for c in ids)
        out, proof = self.players[i].shuffle(self.pk, deck_in, ctx)
        if self.verify_shuffles and not self.native.shuffle_verify(self.pk, deck_in, out, ctx, proof):
            self._reject(i, "shuffle proof rejected", "shuffle_rejected", pile=pile, round=r["round"],
                         turn=turn, deck=self.t_log.put(out), proof=self.t_log.put(proof))
        for c, ct in zip(ids, self._split(out)):
            self.cts[c] = ct
        r["shufflers"].append(i)
        self.t_log.add("shuffle", i, pile=pile, round=r["round"], turn=turn,
                       deck=self.t_log.put(out), proof=self.t_log.put(proof))

    def _top(self, pile: str) -> int:
        self._check_open()
        r = self.rounds.get(pile)
        if r is None:
            raise RuleError(f"no pile {pile!r}")
        if not r["shufflers"] or not self.active <= set(r["shufflers"]):
            raise RuleError(f"pile {pile!r} has not been shuffled by every active player")
        ids = self.zones.get(f"pile:{pile}", [])
        if not ids:
            raise RuleError(f"pile {pile!r} is empty")
        r["drawn"] = True
        return ids[0]

    def reshuffle(self, into: str = "deck", sources=("discard",), shuffle: bool = True) -> list[int]:
        """Gather the cards left in pile ``into`` plus every card in ``sources`` into a new
        draw pile, pad it with dummies to ``deck_size`` cards, and (by default) have every
        active player shuffle it. Returns the real card ids in the new pile."""
        self._check_open()
        if into not in self.rounds and f"pile:{into}" in self.zones:
            raise RuleError(f"{into!r} is not a draw pile")
        bad = [s for s in sources if s not in PUBLIC_ZONES]
        if bad:
            raise RuleError(f"can only reshuffle from {PUBLIC_ZONES}, not {bad}")
        cards = list(self.zones.get(f"pile:{into}", []))
        for s in sources:
            cards += self.zones.get(s, [])
        if len(cards) > self.deck_size:
            raise RuleError(f"{len(cards)} cards do not fit a {self.deck_size}-card shuffle")
        dummies = []
        for j in range(self.deck_size - len(cards)):
            c = len(self.cts)
            self.cts.append(self.native.encode_trivial(encode_card(DUMMY_BASE + j)))
            dummies.append([c, DUMMY_BASE + j])
        for c in cards:
            self.zones[self.zone_of[c]].remove(c)
            self.face.pop(c, None)
            owner = self.facedown_owner.pop(c, None)
            if owner is not None:
                self.players[owner].facedown.pop(c, None)
        new = cards + [c for c, _ in dummies]
        self.zones[f"pile:{into}"] = new
        for c in new:
            self.zone_of[c] = f"pile:{into}"
        rnd = self.rounds[into]["round"] + 1 if into in self.rounds else 0
        self.rounds[into] = {"round": rnd, "shufflers": [], "drawn": False}
        self.t_log.add("reshuffle", None, pile=into, round=rnd, sources=list(sources), cards=cards,
                       dummies=dummies)
        if shuffle:
            self.shuffle_all(into)
        return cards

    # ------------------------------------------------------------ decryption
    def _partials(self, card: int, purpose: str, prefer: int | None, seq: int | None = None) -> list[tuple]:
        """Collect and verify one partial per piece from the responsible active holder.

        Returns [(k, who, d, proof)]. Proofs are bound to the event number ``seq`` at which
        the reveal is logged. A bad one is published as evidence.
        """
        seq = self._seq() if seq is None else seq
        ct = self.cts[card]
        assign = self.scheme.assignment(self.active, prefer=prefer)
        out = []
        for k, who in sorted(assign.items()):
            ctx = self.ctx(purpose, seq, card, k, who)
            d, proof = self.players[who].partial(k, self.piece_keys[k], self.seed_a, ct, ctx)
            if not self.native.verify_partial(self.seed_a, self.piece_keys[k], ct, d, ctx, proof, self.bits):
                self._reject(who, f"bad partial decryption for piece {self.scheme.label(k)} on card {card}",
                             "partial_rejected", purpose=purpose, pos=card, piece=k,
                             d=self.t_log.put(d), proof=self.t_log.put(proof))
            out.append((k, who, d, proof))
        return out

    def _open(self, card: int, partials: list[tuple]) -> int:
        msg, noise = self.native.combine(self.cts[card], [p[2] for p in partials])
        try:
            return decode_card(msg)
        except BadCard:
            raise BadCard(f"card {card} did not decrypt (noise {noise})") from None

    def _public(self, card: int, actor: int | None, claimed: int | None, to: str | None,
                blame: int | None = None) -> int:
        """Open a card for everyone. Dummies always go to "void". Raises if ``claimed`` is wrong."""
        seq = self._seq()
        parts = self._partials(card, "open", None, seq)
        value = self._open(card, parts)
        if is_dummy(value):
            to = "void"
        log = self.t_log
        log.add("open", actor, pos=card, value=value, claimed=claimed, to=to,
                partials=[[k, w, log.put(d), log.put(pr)] for k, w, d, pr in parts])
        src = self.zone_of[card]
        if to is not None:
            self._move(card, to)
        if src.startswith("hand:"):
            owner = int(src[5:])
            if to is not None:
                self.players[owner].hand.pop(card, None)
        self.facedown_owner.pop(card, None)
        if to != "void":
            self.face[card] = value
        if claimed is not None:
            ok = is_dummy(value) if claimed == DUMMY_CLAIM else claimed == value
            if not ok:
                culprit = actor if blame is None else blame
                what = "a dummy" if claimed == DUMMY_CLAIM else str(claimed)
                raise CheatDetected(culprit, f"claimed card {card} is {what}, but it is {value}")
        return value

    def _private(self, actor: int, card: int, viewers: list[int], to: str | None) -> int:
        """Open a card for ``viewers`` only; the transcript gets hash commitments."""
        seq = self._seq()
        parts = self._partials(card, "private", viewers[0], seq)
        value = self._open(card, parts)
        for v in viewers:
            p = self.players[v]
            p.seen.append((seq, card, value))
            p.private_parts[seq] = parts
        self.t_log.add("reveal_private", actor, pos=card, viewers=list(viewers), to=to,
                       partials=[[k, w, h(d), h(pr)] for k, w, d, pr in parts])
        if to is not None:
            self._move(card, to)
        return value

    # ------------------------------------------------------------ primitives
    def deal(self, player: int, count: int = 1, pile: str = "deck") -> list[int]:
        """Draw ``count`` real cards privately to ``player`` (dummies are thrown away)."""
        self._need_active(player)
        got = []
        p = self.players[player]
        while len(got) < count:
            card = self._top(pile)
            value = self._private(player, card, [player], f"hand:{player}")
            p.hand[card] = value
            if p.claim_dummy(card, value):
                self._public(card, player, DUMMY_CLAIM, "void")
                continue
            got.append(value)
        return got

    def deal_public(self, count: int = 1, pile: str = "deck", to: str = "table") -> list[int]:
        """Draw ``count`` real cards face up to ``to`` ("table" or "discard")."""
        if to not in ("table", "discard"):
            raise RuleError("public cards go to 'table' or 'discard'")
        out = []
        while len(out) < count:
            value = self._public(self._top(pile), None, None, to)
            if not is_dummy(value):
                out.append(value)
        return out

    def burn(self, count: int = 1, pile: str = "deck", to: str = "burned") -> list[int]:
        """Move the top ``count`` cards away unseen (face down). Returns their card ids."""
        if to not in ("burned", "table", "discard"):
            raise RuleError("burned cards go to 'burned', 'table' or 'discard'")
        ids = []
        for _ in range(count):
            card = self._top(pile)
            self.t_log.add("move", None, pos=card, to=to)
            self._move(card, to)
            ids.append(card)
        return ids

    def show(self, player: int, card: int) -> int:
        """Player reveals a card from their hand to everyone; it stays in their hand."""
        self._check_open()
        if self.zone_of.get(card) != f"hand:{player}":
            raise CheatDetected(player, f"tried to show card {card}, which is not in their hand")
        self._need_active(player)
        if card in self.face:
            return self.face[card]
        claimed = self.players[player].hand[card]
        return self._public(card, player, claimed, None)

    def reveal_to(self, player: int, card: int, viewers) -> int:
        """Player reveals a hand card privately to ``viewers`` (other active players)."""
        self._check_open()
        self._need_in_hand(player, card)
        viewers = sorted(set(viewers))
        if not viewers or player in viewers or not set(viewers) <= self.active:
            raise RuleError("viewers must be other active players")
        return self._private(player, card, viewers, None)

    def give(self, player: int, card: int, to: int) -> None:
        """Pass a hand card to another active player, who learns its value privately."""
        self._check_open()
        self._need_in_hand(player, card)
        if to == player or to not in self.active:
            raise RuleError("can only give to another active player")
        value = self._private(player, card, [to], f"hand:{to}")
        self.players[player].hand.pop(card, None)
        self.players[to].hand[card] = value

    def play(self, player: int, card: int, face_up: bool = True, to: str = "table") -> int | None:
        """Move a hand card to "table" or "discard". Face up opens it for everyone
        (returns the value); face down keeps it hidden until ``flip``."""
        self._check_open()
        self._need_in_hand(player, card)
        if to not in ("table", "discard"):
            raise RuleError("cards are played to 'table' or 'discard'")
        p = self.players[player]
        if face_up:
            return self._public(card, player, p.hand[card], to)
        self.t_log.add("move", player, pos=card, to=to)
        self._move(card, to)
        p.facedown[card] = p.hand.pop(card)
        self.facedown_owner[card] = player
        return None

    def discard(self, player: int, card: int, face_up: bool = False) -> int | None:
        return self.play(player, card, face_up=face_up, to="discard")

    def flip(self, card: int) -> int:
        """Reveal a face-down card on the table, in the discard pile, or burned. If a
        player played it face down, their knowledge of it is checked."""
        self._check_open()
        zone = self.zone_of.get(card)
        if zone not in PUBLIC_ZONES:
            raise RuleError(f"card {card} is not face down on the table/discard/burned")
        if card in self.face:
            return self.face[card]
        owner = self.facedown_owner.get(card)
        claimed = self.players[owner].facedown.get(card) if owner is not None else None
        value = self._public(card, None, claimed, None, blame=owner)
        if owner is not None:
            self.players[owner].facedown.pop(card, None)
        return value

    # ------------------------------------------------------------- dropouts
    def leave(self, player: int):
        """A player drops out (or is removed). Their pieces are answered by others."""
        self._need_active(player)
        self.active.discard(player)
        self.t_log.add("leave", player, active=sorted(self.active))
        if len(self.active) < self.t:
            raise NotEnoughPlayers(f"only {len(self.active)} active players, threshold is {self.t}")

    # ------------------------------------------------------------------ end
    def end(self, departed_reveal: bool = False):
        """Publish what each player saw privately, and their key secrets, so anyone can
        audit the game. Players who left are gone, so by default they reveal nothing;
        ``departed_reveal=True`` simulates them coming back for the audit."""
        log = self.t_log
        who = [m for m in self.members if m in self.active or departed_reveal]
        for i in who:
            p = self.players[i]
            for parts in p.private_parts.values():
                for _, _, d, pr in parts:
                    log.put(d), log.put(pr)
            log.add("reveal_seen", i, seen=[[seq, value] for seq, _, value in p.seen])
        for i in who:
            p = self.players[i]
            log.add("reveal_secrets", i, attempt=self.attempt,
                    contribs=[[k, log.put(s), log.put(e)] for k, (_, s, e) in sorted(p.contribs.items())])
        log.add("end", None)
        self.ended = True
