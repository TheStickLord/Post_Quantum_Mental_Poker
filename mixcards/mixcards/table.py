"""A card table run in one process: t-of-n key generation, then three card primitives.

Every player is simulated here, so "broadcast" means appending to the transcript and
"private delivery" means a direct method call. Proof checks are deterministic, so the
table verifies each public proof once on behalf of all players. Everything public goes
into the transcript, so ``verifier.verify_transcript`` can recheck the game alone.

Primitives (each proof is checked as it happens and logged for the verifier):

    shuffle()              every player in turn re-encrypts and permutes the deck, with an
                           ilmx shuffle proof. Once per game, before any card is drawn.
    draw(p, count=1)       move the top card(s) of the deck into player p's hand. The
                           players jointly decrypt it *for p only*, with partial-decryption
                           proofs; nobody else learns the value.
    reveal(card=None)      open a card for everyone and put it face up on the table: a card
                           from a player's hand (their knowledge of it is checked), or, with
                           no argument, the top card of the deck.

Cards and zones
---------------
Every card is a ciphertext with a fixed id (an int) and sits in exactly one zone:

    "deck"        the shuffled, face-down deck, top first
    "hand:<i>"    player i's hand (only player i knows the values)
    "table"       revealed cards, face up, in the order they were revealed

Setup and the end of the game are not game moves: ``setup()`` runs the distributed key
generation and creates the deck, and ``end()`` publishes what everyone saw privately plus
their key secrets, so ``verify_transcript`` can audit the whole game exactly.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field

from .cards import BadCard, decode_card, encode_card
from .native import Native, load, piece_bits
from .sharing import NotEnoughPlayers, ReplicatedScheme
from .transcript import Transcript, h

MAX_VALUE = 0xFF00           # card values must be in [0, MAX_VALUE)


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
        if any(not 0 <= v < MAX_VALUE for v in self.values):
            raise ValueError(f"card values must be in [0, {MAX_VALUE})")
        cls = player_cls or {}
        self.players = [(cls.get(i, Player) if isinstance(cls, dict) else cls)(i, self.native, self.scheme)
                        for i in range(players)]
        self.active = set(range(players))          # players who passed key generation
        self.disqualified: list[int] = []
        self.attempt = 0
        self.game_id = os.urandom(16).hex()
        self.t_log = Transcript()
        self.seed_a = b""
        self.piece_keys: list[bytes] = []
        self.pk = b""
        # cards
        self.cts: list[bytes] = []                 # card id -> current ciphertext
        self.zones: dict[str, list[int]] = {}      # zone -> card ids (deck: top first)
        self.zone_of: dict[int, str] = {}          # card id -> zone
        self.face: dict[int, int] = {}             # card id -> value, for revealed cards
        self.shuffled_by: list[int] = []           # players who shuffled the deck, in order
        self.ended = False

    # --------------------------------------------------------------- basics
    @property
    def members(self) -> list[int]:
        return self.scheme.members

    @property
    def bits(self) -> int:
        return piece_bits(self.scheme.n)

    @property
    def deck(self) -> list[int]:
        """Card ids left in the deck, top first (copy)."""
        return list(self.zones.get("deck", []))

    @property
    def table(self) -> list[int]:
        """Revealed card ids, in the order they were revealed (copy). Values: ``face``."""
        return list(self.zones.get("table", []))

    def hand(self, player: int) -> list[int]:
        """Card ids in a player's hand (copy). Values: ``players[player].hand``."""
        return list(self.zones.get(f"hand:{player}", []))

    def ctx(self, *parts) -> bytes:
        return game_ctx(self.game_id, *parts)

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
        if not self.cts:
            raise RuleError("call setup() first")

    def _need_shuffled(self):
        self._check_open()
        if not self.shuffled_by:
            raise RuleError("the deck has not been shuffled yet; call shuffle() first")

    def _need_active(self, player: int):
        if player not in self.active:
            raise RuleError(f"player {player} is not at the table")

    # ---------------------------------------------------------------- setup
    def setup(self):
        log = self.t_log
        log.add("game", None, game_id=self.game_id, seats=self.n, t=self.t,
                deck=self.deck_size, values=self.values)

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
        self.zones = {"deck": list(range(self.deck_size))}
        self.zone_of = {c: "deck" for c in range(self.deck_size)}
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

    # ------------------------------------------------------------ decryption
    def _partials(self, card: int, purpose: str, prefer: int | None, seq: int | None = None) -> list[tuple]:
        """Collect and verify one partial per piece from the responsible holder.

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

    # ------------------------------------------------------------ primitives
    def shuffle(self):
        """Every player, in seat order, re-encrypts and permutes the whole deck and proves
        it with an ilmx shuffle proof. Once per game, before the first draw or reveal.
        Nobody knows the final order unless *every* shuffler colludes."""
        self._check_open()
        if self.shuffled_by:
            raise RuleError("the deck has already been shuffled")
        ids = self.zones["deck"]
        for turn, i in enumerate(sorted(self.active)):
            ctx = self.ctx("shuffle", turn, i)
            deck_in = b"".join(self.cts[c] for c in ids)
            out, proof = self.players[i].shuffle(self.pk, deck_in, ctx)
            if self.verify_shuffles and not self.native.shuffle_verify(self.pk, deck_in, out, ctx, proof):
                self._reject(i, "shuffle proof rejected", "shuffle_rejected", turn=turn,
                             deck=self.t_log.put(out), proof=self.t_log.put(proof))
            for c, ct in zip(ids, self._split(out)):
                self.cts[c] = ct
            self.shuffled_by.append(i)
            self.t_log.add("shuffle", i, turn=turn, deck=self.t_log.put(out), proof=self.t_log.put(proof))

    def draw(self, player: int, count: int = 1) -> list[int]:
        """Move the top ``count`` cards of the deck into ``player``'s hand. Only that player
        learns the values (in ``players[player].hand``). Returns the card ids."""
        self._need_shuffled()
        self._need_active(player)
        if count > len(self.zones["deck"]):
            raise RuleError(f"only {len(self.zones['deck'])} cards left in the deck")
        p = self.players[player]
        ids = []
        for _ in range(count):
            card = self.zones["deck"][0]
            seq = self._seq()
            parts = self._partials(card, "draw", player, seq)
            value = self._open(card, parts)
            p.seen.append((seq, card, value))
            p.private_parts[seq] = parts
            p.hand[card] = value
            # only hashes go public; the partials themselves are revealed at end()
            self.t_log.add("draw", player, pos=card, partials=[[k, w, h(d), h(pr)] for k, w, d, pr in parts])
            self._move(card, f"hand:{player}")
            ids.append(card)
        return ids

    def reveal(self, card: int | None = None) -> int:
        """Open a card for everyone and put it face up on the table. Returns its value.

        ``card=None`` reveals the top card of the deck. Otherwise ``card`` must be in a
        player's hand; that player's claimed value is checked against the decryption, and
        a false claim raises ``CheatDetected``."""
        self._need_shuffled()
        if card is None:
            if not self.zones["deck"]:
                raise RuleError("the deck is empty")
            card = self.zones["deck"][0]
        zone = self.zone_of.get(card)
        if zone is None:
            raise RuleError(f"no card {card}")
        if zone == "table":
            raise RuleError(f"card {card} is already revealed")
        if zone == "deck" and card != self.zones["deck"][0]:
            raise RuleError("only the top card of the deck can be revealed")
        owner = int(zone[5:]) if zone.startswith("hand:") else None
        claimed = self.players[owner].hand[card] if owner is not None else None

        seq = self._seq()
        parts = self._partials(card, "reveal", None, seq)
        value = self._open(card, parts)
        log = self.t_log
        log.add("reveal", owner, pos=card, value=value, claimed=claimed,
                partials=[[k, w, log.put(d), log.put(pr)] for k, w, d, pr in parts])
        self._move(card, "table")
        self.face[card] = value
        if owner is not None:
            self.players[owner].hand.pop(card, None)
            if claimed != value:
                raise CheatDetected(owner, f"claimed card {card} is {claimed}, but it is {value}")
        return value

    # ------------------------------------------------------------------ end
    def end(self):
        """Publish what each player saw privately, and their key secrets, so anyone can
        audit the game exactly. No more moves are allowed afterwards."""
        log = self.t_log
        for i in self.members:
            p = self.players[i]
            for parts in p.private_parts.values():
                for _, _, d, pr in parts:
                    log.put(d), log.put(pr)
            log.add("reveal_seen", i, seen=[[seq, value] for seq, _, value in p.seen])
        for i in self.members:
            p = self.players[i]
            log.add("reveal_secrets", i, attempt=self.attempt,
                    contribs=[[k, log.put(s), log.put(e)] for k, (_, s, e) in sorted(p.contribs.items())])
        log.add("end", None)
        self.ended = True
