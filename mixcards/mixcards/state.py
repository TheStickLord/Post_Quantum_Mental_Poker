"""GameState: the public state of a game, rebuilt one event at a time.

This is the single source of truth for the rules. Every player's node keeps its own
``GameState`` and applies every event to it as it arrives, so each player checks every
proof themselves; ``verifier.verify_transcript`` replays a saved transcript through the
same class. It never sees anyone's secrets.

What ``apply`` checks:

* **Setup:** the seed commitments are opened correctly and the seed is recomputed;
  every player's key proof verifies; the joint key and the starting deck are recomputed.
* **shuffle:** every player shuffles exactly once, in seat order, before any card is
  drawn or revealed, and each ilmx shuffle proof verifies on the previous ciphertexts.
* **draw:** always the top card of the deck, with one partial decryption from every player.
* **reveal:** the top card of the deck or a card from the revealing player's own hand;
  every partial proof verifies, and the logged value and the owner's claim match the
  decryption.
* **End:**
  - what each player claims to have drawn is checked against the partials committed at the time;
  - each revealed secret key matches that player's public key exactly;
  - every partial passes the exact audit (``d_i - u*s_i`` is flooding-sized);
  - all known cards are distinct cards of the deck.

``Report.errors`` lists problems that make the game record invalid (a bad proof that was
accepted, a broken rule, an edited transcript), with the player to blame where there is
one. ``Report.cheaters`` lists players caught *and correctly handled*: a rejected key,
shuffle or partial with public evidence, or a false claim about a card. A game can be
valid and still have a cheater. ``Report.warnings`` lists checks that could not be done,
e.g. a game with no end event.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from .cards import BadCard, decode_card, encode_card
from .native import load
from .transcript import Event, Transcript, h

MAX_VALUE = 0xFF00           # card values must be in [0, MAX_VALUE)


def game_ctx(game_id: str, *parts) -> bytes:
    """Context string every proof is bound to."""
    return ("mixcards|" + game_id + "|" + "|".join(map(str, parts))).encode()


def derive_seed_a(game_id: str, reveals: list[bytes], size: int) -> bytes:
    import hashlib
    sh = hashlib.shake_256(b"mixcards-seed|" + game_id.encode())
    for r in reveals:
        sh.update(r)
    return sh.digest(size)


@dataclass
class Report:
    errors: list[tuple[int | None, str]] = field(default_factory=list)
    cheaters: list[tuple[int, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checked: Counter = field(default_factory=Counter)

    @property
    def ok(self) -> bool:
        return not self.errors

    @property
    def culprits(self) -> set[int]:
        return {p for p, _ in self.errors if p is not None} | {p for p, _ in self.cheaters}

    def summary(self) -> str:
        lines = ["VALID" if self.ok else "INVALID"]
        lines += [f"  checked {n} x {what}" for what, n in sorted(self.checked.items())]
        lines += [f"  ERROR ({'player ' + str(p) if p is not None else 'game'}): {m}" for p, m in self.errors]
        lines += [f"  caught cheating (player {p}): {m}" for p, m in self.cheaters]
        lines += [f"  warning: {w}" for w in self.warnings]
        return "\n".join(lines)


class _Stop(Exception):
    pass


class GameState:
    """Public game state. ``apply`` each event of a transcript in order."""

    def __init__(self, t: Transcript):
        self.t = t
        self.r = Report()
        self.seq = -1
        self.ended = self.aborted = self.stopped = False
        self.game_id = None
        self.seats = 0
        self.face: dict[int, int] = {}         # card id -> value, for revealed cards

    # ------------------------------------------------------------ applying
    def apply(self, ev: Event) -> None:
        """Check one event and update the state. Problems go into ``self.r``; a problem
        that makes the rest of the game meaningless sets ``self.stopped``."""
        if self.stopped:
            self.r.errors.append((ev.player, f"event {ev.kind!r} after the game record broke"))
            return
        self.seq += 1
        try:
            fn = getattr(self, "on_" + ev.kind, None)
            if fn is None:
                self.err(ev.player, f"unknown event kind {ev.kind!r}", fatal=True)
            if (self.seq == 0) != (ev.kind == "game"):
                self.err(None, "a game starts with exactly one game event", fatal=True)
            if self.ended:
                self.err(None, f"event {ev.kind!r} after end", fatal=True)
            if self.aborted:
                self.err(None, f"game continued ({ev.kind!r}) after cheating was caught", fatal=True)
            fn(ev, **ev.data)
        except _Stop:
            self.stopped = True
        except Exception as e:  # malformed event
            self.r.errors.append((None, f"malformed event {ev.kind!r}: {type(e).__name__}: {e}"))
            self.stopped = True

    def report(self) -> Report:
        """The report so far, with warnings for checks that could not be done."""
        r = Report(list(self.r.errors), list(self.r.cheaters), list(self.r.warnings), Counter(self.r.checked))
        if self.stopped:
            pass
        elif self.aborted:
            r.warnings.append("game was stopped after cheating was caught")
        elif not self.ended:
            r.warnings.append("game has no end event: private draws and the secret-key audit were not checked")
        return r

    # ------------------------------------------------- checks used by players
    def key_ok(self, player: int, b: bytes, proof: bytes) -> bool:
        return self.nat.verify_key(self.seed_a, b, self.ctx("key", player), proof, 0)

    def shuffle_ok(self, player: int, deck_out: bytes, proof: bytes) -> bool:
        if len(deck_out) != self.nat.sizes.ct * self.deck_size:
            return False
        return self.nat.shuffle_verify(self.pk, b"".join(self.cts), deck_out, self.ctx("shuffle", player), proof)

    def share_ctx(self, purpose: str, seq: int, card: int, who: int) -> bytes:
        return self.ctx(purpose, seq, card, who)

    def share_ok(self, purpose: str, seq: int, card: int, who: int, d: bytes, proof: bytes) -> bool:
        return self.nat.verify_partial(self.seed_a, self.keys[who], self.cts[card], d,
                                       self.share_ctx(purpose, seq, card, who), proof, 0)

    def combine(self, card: int, ds: list[bytes]) -> int:
        """Combine one partial decryption per player into the card value (raises BadCard)."""
        msg, noise = self.nat.combine(self.cts[card], ds)
        try:
            return decode_card(msg)
        except BadCard:
            raise BadCard(f"card {card} did not decrypt (noise {noise})") from None

    @property
    def deck(self) -> list[int]:
        return list(self.zones.get("deck", [])) if self.game_id else []

    # ------------------------------------------------------------- helpers
    def err(self, player, msg, fatal=False):
        self.r.errors.append((player, msg))
        if fatal:
            raise _Stop

    def cheat(self, player, msg):
        self.r.cheaters.append((player, msg))
        self.aborted = True

    def rejected(self, ev, valid: bool, what: str, reason: str):
        """Evidence of cheating: the rejected proof must really be invalid."""
        if valid:
            self.err(None, f"player {ev.player}'s {what} was rejected but its proof is valid")
            self.aborted = True
        else:
            self.cheat(ev.player, f"cheating {what}: {reason}")

    def blob(self, key, what):
        try:
            return self.t.get(key)
        except (KeyError, ValueError) as e:
            self.err(None, f"{what}: {e}", fatal=True)

    def ctx(self, *parts) -> bytes:
        return game_ctx(self.game_id, *parts)

    def move(self, card, to):
        self.zones[self.zone_of[card]].remove(card)
        self.zones.setdefault(to, []).append(card)
        self.zone_of[card] = to

    def top(self, where):
        """The top card of the deck, once every player has shuffled it."""
        if self.shuffled_by != list(range(self.seats)):
            self.err(None, f"{where}: deck used before every player shuffled it", fatal=True)
        self.started = True
        return self.zones["deck"][0] if self.zones["deck"] else None

    def check_senders(self, partials, where):
        if [w for w, *_ in partials] != list(range(self.seats)):
            self.err(None, f"{where}: partials are not one from every player in seat order", fatal=True)

    def verify_partials(self, ct, purpose, seq, pos, partials, where):
        """Verify proofs for [(who, d, proof)] and return the combined card value."""
        for who, d, proof in partials:
            self.r.checked["partial proof"] += 1
            if not self.nat.verify_partial(self.seed_a, self.keys[who], ct, d,
                                           self.ctx(purpose, seq, pos, who), proof, 0):
                self.err(who, f"{where}: invalid partial decryption")
                return None
            self.audit_items.append((who, ct, d, where))
        msg, _noise = self.nat.combine(ct, [d for _, d, _ in partials])
        try:
            return decode_card(msg)
        except BadCard:
            self.err(None, f"{where}: partials do not decrypt to a card")
            return None

    # ---------------------------------------------------------- setup events
    def on_game(self, ev, game_id, seats, deck, values):
        self.game_id, self.seats, self.deck_size, self.values = game_id, seats, deck, list(values)
        if seats < 2 or any(not 0 <= v < MAX_VALUE for v in self.values) or len(set(self.values)) != deck:
            self.err(None, "invalid game parameters", fatal=True)
        self.nat = load(deck)
        self.commits, self.reveals = {}, {}
        self.seed_a = self.pk = self.cts = None
        self.keys: list[bytes] = []
        self.zones, self.zone_of, self.known = {}, {}, {}
        self.shuffled_by, self.started = [], False
        self.privates, self.private_value = {}, {}
        self.audit_items, self.secrets = [], {}

    def on_seed_commit(self, ev, commit):
        if self.reveals or ev.player != len(self.commits):
            self.err(ev.player, "seed commitment out of order", fatal=True)
        self.commits[ev.player] = commit

    def on_seed_reveal(self, ev, r):
        if len(self.commits) != self.seats or ev.player != len(self.reveals):
            self.err(ev.player, "seed reveal out of order", fatal=True)
        rb = bytes.fromhex(r)
        if h(rb) != self.commits[ev.player]:
            self.err(ev.player, "seed reveal does not match commitment", fatal=True)
        self.reveals[ev.player] = rb
        if len(self.reveals) == self.seats:
            self.seed_a = derive_seed_a(self.game_id, [self.reveals[i] for i in range(self.seats)],
                                        self.nat.sizes.seed)
            self.r.checked["seed reveal"] += self.seats

    def _key_turn(self, ev):
        if self.seed_a is None or self.pk is not None or ev.player != len(self.keys):
            self.err(ev.player, "key out of order", fatal=True)
        return self.ctx("key", ev.player)

    def on_key(self, ev, b, proof):
        ctx = self._key_turn(ev)
        bb = self.blob(b, "key")
        self.r.checked["key proof"] += 1
        if not self.nat.verify_key(self.seed_a, bb, ctx, self.blob(proof, "key proof"), 0):
            self.err(ev.player, "key proof does not verify", fatal=True)
        self.keys.append(bb)

    def on_key_rejected(self, ev, b, proof, reason):
        ctx = self._key_turn(ev)
        self.rejected(ev, self.nat.verify_key(self.seed_a, self.blob(b, "key"), ctx,
                                              self.blob(proof, "key proof"), 0), "key", reason)

    def on_joint_key(self, ev, pk):
        if len(self.keys) != self.seats or self.pk is not None:
            self.err(None, "joint key out of order", fatal=True)
        self.pk = self.nat.combine_pk(self.seed_a, self.keys)
        if h(self.pk) != pk:
            self.err(None, "joint public key does not match the players' keys", fatal=True)
        self.r.checked["joint key"] += 1

    def on_deck(self, ev, deck):
        if self.pk is None or self.cts is not None:
            self.err(None, "deck out of order", fatal=True)
        want = [self.nat.encode_trivial(encode_card(v)) for v in self.values]
        if h(b"".join(want)) != deck:
            self.err(None, "starting deck is not the public encoding of the card values", fatal=True)
        self.cts = want
        self.zones = {"deck": list(range(self.deck_size))}
        self.zone_of = {c: "deck" for c in range(self.deck_size)}

    # ---------------------------------------------------------- shuffle events
    def _shuffle_turn(self, ev, out_key):
        if self.cts is None or self.started or ev.player != len(self.shuffled_by) or ev.player >= self.seats:
            self.err(ev.player, "shuffle out of turn", fatal=True)
        out = self.blob(out_key, "shuffled deck")
        if len(out) != self.nat.sizes.ct * self.deck_size:
            self.err(ev.player, "shuffled deck has the wrong size", fatal=True)
        return b"".join(self.cts), out, self.ctx("shuffle", ev.player)

    def on_shuffle(self, ev, deck, proof):
        deck_in, out, ctx = self._shuffle_turn(ev, deck)
        self.r.checked["shuffle proof"] += 1
        if not self.nat.shuffle_verify(self.pk, deck_in, out, ctx, self.blob(proof, "shuffle proof")):
            self.err(ev.player, "shuffle proof does not verify", fatal=True)
        ct = self.nat.sizes.ct
        self.cts = [out[j * ct:(j + 1) * ct] for j in range(self.deck_size)]
        self.shuffled_by.append(ev.player)

    def on_shuffle_rejected(self, ev, deck, proof, reason):
        deck_in, out, ctx = self._shuffle_turn(ev, deck)
        self.rejected(ev, self.nat.shuffle_verify(self.pk, deck_in, out, ctx, self.blob(proof, "shuffle proof")),
                      "shuffle", reason)

    # ------------------------------------------------------------ card events
    def on_draw(self, ev, pos, partials):
        where = f"draw of card {pos} (event {self.seq})"
        p = ev.player
        if p not in range(self.seats):
            self.err(p, f"{where}: no such player", fatal=True)
        if pos != self.top(where):
            self.err(p, f"{where}: not the top card of the deck", fatal=True)
        self.check_senders(partials, where)
        self.privates[self.seq] = {"pos": pos, "ct": self.cts[pos], "viewer": p,
                                   "partials": [tuple(x) for x in partials]}
        self.move(pos, f"hand:{p}")

    def on_reveal(self, ev, pos, value, claimed, partials):
        where = f"reveal of card {pos} (event {self.seq})"
        zone = self.zone_of.get(pos)
        p = ev.player
        if zone == "deck":
            if p is not None or claimed is not None or pos != self.top(where):
                self.err(p, f"{where}: only the top card of the deck can be revealed from it", fatal=True)
        elif zone is not None and zone.startswith("hand:"):
            if zone != f"hand:{p}" or claimed is None:
                self.err(p, f"{where}: only the owner reveals a hand card", fatal=True)
        else:
            self.err(p, f"{where}: card cannot be revealed here", fatal=True)
        self.check_senders(partials, where)
        got = self.verify_partials(self.cts[pos], "reveal", self.seq, pos,
                                   [(w, self.blob(d, where), self.blob(pr, where)) for w, d, pr in partials],
                                   where)
        self.move(pos, "table")
        if got is None:
            return
        if got != value:
            self.err(None, f"{where}: logged value {value} but partials give {got}")
        if claimed is not None and claimed != got:
            self.cheat(p, f"{where}: claimed {claimed} but the card is {got}")
        self.known[pos] = got
        self.face[pos] = got

    def on_partial_rejected(self, ev, purpose, pos, d, proof, reason):
        valid = self.nat.verify_partial(self.seed_a, self.keys[ev.player], self.cts[pos],
                                        self.blob(d, "rejected partial"),
                                        self.ctx(purpose, self.seq, pos, ev.player),
                                        self.blob(proof, "rejected proof"), 0)
        self.rejected(ev, valid, "partial decryption", reason)

    # -------------------------------------------------------------- end events
    def on_reveal_seen(self, ev, seen):
        p = ev.player
        claims = {seq: v for seq, v in seen}
        mine = sorted(seq for seq, rec in self.privates.items() if rec["viewer"] == p)
        if sorted(claims) != mine or len(claims) != len(seen):
            self.err(p, "revealed draws do not match the draws they made")
        for seq in mine:
            if seq not in claims:
                continue
            rec = self.privates[seq]
            where = f"draw at event {seq}"
            if seq not in self.private_value:
                parts = []
                for w, hd, hp in rec["partials"]:
                    if hd not in self.t.blobs or hp not in self.t.blobs:
                        self.err(p, f"{where}: private partials not revealed")
                        break
                    parts.append((w, self.blob(hd, where), self.blob(hp, where)))
                else:
                    self.private_value[seq] = self.verify_partials(rec["ct"], "draw", seq, rec["pos"],
                                                                   parts, where)
            got = self.private_value.get(seq)
            if got is None:
                continue
            if claims[seq] != got:
                self.err(p, f"{where}: claims card {rec['pos']} was {claims[seq]} but it is {got}")
            self.known[rec["pos"]] = got

    def on_reveal_secret(self, ev, s, e):
        p = ev.player
        if p not in range(self.seats) or p in self.secrets or self.pk is None:
            self.err(p, "secret key revealed out of order", fatal=True)
        sk = self.blob(s, "secret key")
        self.r.checked["revealed secret key"] += 1
        if not self.nat.check_key(self.seed_a, self.keys[p], sk, self.blob(e, "secret key"), 0):
            self.err(p, "revealed secret key does not match their public key")
            return
        self.secrets[p] = sk

    def on_end(self, ev):
        self.ended = True
        missing = [i for i in range(self.seats) if i not in self.secrets]
        if missing:
            self.r.warnings.append(f"players {missing} did not reveal their keys: exact partial audit skipped")
        for who, ct, d, where in self.audit_items:
            if who in self.secrets:
                self.r.checked["exact partial audit"] += 1
                if not self.nat.audit_partial(ct, d, self.secrets[who]):
                    self.err(who, f"{where}: partial decryption fails the exact audit")
        unchecked = sorted(seq for seq in self.privates if seq not in self.private_value)
        if unchecked:
            self.r.warnings.append(f"draws at events {unchecked} were not revealed at the end")
        real = list(self.known.values())
        if len(set(real)) != len(real) or not set(real) <= set(self.values):
            self.err(None, "known cards are not distinct cards of the deck")
