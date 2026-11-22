"""Card-game primitives: reveal_to, give, play/discard (face up or down), flip, burn,
reshuffle with dummy padding. Each is checked live and by the verifier."""

import pytest

from conftest import FakeShuffler, make_table
from mixcards import CheatDetected, RuleError, Table, is_dummy, verify_transcript


def verify(tb):
    r = verify_transcript(tb.t_log, check_shuffles=False)
    return r


def finish(tb):
    tb.end(departed_reveal=True)
    r = verify(tb)
    assert r.ok and not r.cheaters, r.summary()
    return r


def values_logged(tb) -> set:
    """Every card value that appears in plain text in the transcript."""
    return {e.data["value"] for e in tb.t_log.events if e.kind == "open"}


# --------------------------------------------------------------- reveal_to

def test_reveal_to_one_player():
    tb = make_table(3, 2, deck=8)
    [v] = tb.deal(0, 1)
    [card] = tb.hand(0)
    assert tb.reveal_to(0, card, [2]) == v
    assert [c for _, c, _ in tb.players[2].seen] == [card]
    assert tb.players[1].seen == []                 # player 1 learned nothing
    assert v not in values_logged(tb)               # and nothing public
    assert tb.hand(0) == [card]                     # card stays with its owner
    r = finish(tb)
    assert r.checked["partial proof"] == 2 * len(tb.scheme)     # the deal + the reveal


def test_reveal_to_several_players():
    tb = make_table(4, 3, deck=8)
    tb.deal(1, 1)
    [card] = tb.hand(1)
    tb.reveal_to(1, card, [0, 3])
    assert all(card in [c for _, c, _ in tb.players[i].seen] for i in (0, 3))
    assert tb.players[2].seen == []
    finish(tb)


def test_reveal_to_rules():
    tb = make_table(3, 2, deck=8)
    tb.deal(0, 1)
    [card] = tb.hand(0)
    for viewers in ([0], [], [7]):
        with pytest.raises(RuleError):
            tb.reveal_to(0, card, viewers)
    with pytest.raises(RuleError):
        tb.reveal_to(1, card, [2])                  # not player 1's card


# ------------------------------------------------------------------- give

def test_give_moves_card_privately():
    tb = make_table(3, 2, deck=8)
    [v] = tb.deal(0, 1)
    [card] = tb.hand(0)
    tb.give(0, card, 2)
    assert tb.hand(0) == [] and tb.hand(2) == [card]
    assert tb.players[2].hand == {card: v} and tb.players[0].hand == {}
    assert v not in values_logged(tb)
    with pytest.raises(CheatDetected):
        tb.show(0, card)                            # no longer theirs
    assert tb.show(2, card) == v
    finish(tb)


def test_give_to_departed_player_refused():
    tb = make_table(3, 2, deck=8)
    tb.deal(0, 1)
    tb.leave(1)
    with pytest.raises(RuleError):
        tb.give(0, tb.hand(0)[0], 1)


# ------------------------------------------------------ play / discard / flip

def test_play_face_up_and_face_down_then_flip():
    tb = make_table(3, 2, deck=8)
    a, b = tb.deal(0, 2)
    ca, cb = tb.hand(0)
    assert tb.play(0, ca) == a                      # face up: opened for everyone
    assert tb.play(0, cb, face_up=False) is None    # face down: hidden
    assert tb.zone("table") == [ca, cb]
    assert a in values_logged(tb) and b not in values_logged(tb)
    assert tb.flip(cb) == b                          # later turned over
    assert b in values_logged(tb)
    finish(tb)


def test_discard_and_burn_and_flip_burned():
    tb = make_table(3, 2, deck=8)
    tb.deal(1, 2)
    c1, c2 = tb.hand(1)
    tb.discard(1, c1)                                # face down
    v2 = tb.discard(1, c2, face_up=True)
    [burned] = tb.burn(1)
    assert tb.zone("discard") == [c1, c2] and tb.zone("burned") == [burned]
    assert v2 in values_logged(tb)
    tb.flip(burned)                                  # nobody's claim to check
    tb.flip(c1)                                      # player 1's knowledge is checked
    finish(tb)


def test_lying_about_a_face_down_card():
    tb = make_table(3, 2, deck=8)
    [v] = tb.deal(2, 1)
    [card] = tb.hand(2)
    tb.play(2, card, face_up=False)
    tb.players[2].facedown[card] = v + 1             # claims it was something else
    with pytest.raises(CheatDetected) as ei:
        tb.flip(card)
    assert ei.value.player == 2
    r = verify(tb)
    assert r.ok and [p for p, _ in r.cheaters] == [2], r.summary()


def test_flip_rules():
    tb = make_table(3, 2, deck=8)
    tb.deal(0, 1)
    with pytest.raises(RuleError):
        tb.flip(tb.hand(0)[0])                       # hand cards are shown, not flipped
    with pytest.raises(RuleError):
        tb.flip(tb.pile()[0])                        # nor the draw pile


def test_deal_public_to_discard():
    tb = make_table(3, 2, deck=8)
    [v] = tb.deal_public(1, to="discard")
    assert tb.face[tb.zone("discard")[0]] == v
    finish(tb)


# --------------------------------------------------------------- reshuffle

def play_out_and_reshuffle(tb):
    """Deal every card, discard some, put the discard pile back and deal again."""
    for p in range(tb.n):
        tb.deal(p, 2)
    tb.deal_public(tb.deck_size - 2 * tb.n, to="discard")
    assert tb.pile() == []
    for p in range(tb.n):
        tb.discard(p, tb.hand(p)[0])                 # one face-down discard each
    back = tb.reshuffle("deck", sources=("discard",))
    assert len(back) == tb.deck_size - tb.n          # public discards + face-down discards
    assert len(tb.pile()) == tb.deck_size            # padded with dummies
    return back


def test_reshuffle_discard_pile_and_skip_dummies():
    tb = make_table(3, 2, deck=8)
    back = play_out_and_reshuffle(tb)
    got = []
    for p in range(tb.n):
        got += tb.deal(p, 1)
    got += tb.deal_public(len(back) - tb.n)
    assert not any(is_dummy(v) for v in got)
    voided = tb.zone("void")
    assert len(voided) == tb.deck_size - len(back) - len(tb.pile()) + 0 or voided  # some dummies were drawn
    in_play = [tb.players[p].hand[c] for p in range(tb.n) for c in tb.hand(p)] + \
              [tb.face[c] for c in tb.zone("table")]
    assert len(in_play) == len(set(in_play)) == tb.deck_size - 0 - len(tb.zone("discard"))
    r = finish(tb)
    assert any(e.kind == "open" and e.data["to"] == "void" for e in tb.t_log.events)


def test_cannot_draw_before_reshuffled_pile_is_shuffled():
    tb = make_table(3, 2, deck=8)
    tb.deal_public(2, to="discard")
    tb.reshuffle("deck", shuffle=False)
    with pytest.raises(RuleError):
        tb.deal(0, 1)
    tb.shuffle_all("deck")
    tb.deal(0, 1)
    finish(tb)


def test_cannot_shuffle_after_drawing():
    tb = make_table(3, 2, deck=8)
    tb.deal(0, 1)
    with pytest.raises(RuleError):
        tb.shuffle_one(0)


def test_reshuffle_into_a_second_pile():
    tb = make_table(3, 2, deck=8)
    tb.deal_public(3, to="discard")
    back = tb.reshuffle("stock", sources=("discard",))
    assert len(back) == 3 and len(tb.pile("stock")) == 8
    assert len(tb.pile("deck")) == 5                 # the main deck is untouched
    tb.deal(1, 1, pile="stock")
    tb.deal(1, 1, pile="deck")
    finish(tb)


class KeepsDummies(FakeShuffler):
    def claim_dummy(self, card, value):
        return False                                 # keeps padding cards in hand


class CallsEverythingADummy(FakeShuffler):
    def claim_dummy(self, card, value):
        return True                                  # tries to throw away a real card


def test_keeping_a_dummy_is_caught_at_the_end():
    tb2 = make_table(2, 2, deck=4, player_cls={0: KeepsDummies})
    tb2.deal_public(2, to="discard")
    tb2.deal(1, 2)                                   # deck empty; 2 cards in discard
    tb2.reshuffle("deck")                            # 2 real + 2 dummies
    got = tb2.deal(0, 4)                             # player 0 ends up holding the dummies
    assert sum(is_dummy(v) for v in got) == 2
    tb2.end()
    r = verify(tb2)
    assert not r.ok and r.culprits == {0}, r.summary()
    assert any("kept a dummy" in m for _, m in r.errors)


def test_false_dummy_claim_is_caught():
    tb = make_table(2, 2, deck=4, player_cls={1: CallsEverythingADummy})
    with pytest.raises(CheatDetected) as ei:
        tb.deal(1, 1)
    assert ei.value.player == 1
    r = verify(tb)
    assert r.ok and [p for p, _ in r.cheaters] == [1], r.summary()


# ------------------------------------------------------------ verifier rules

def test_verifier_rejects_playing_someone_elses_card():
    tb = make_table(3, 2, deck=8)
    [v] = tb.deal(0, 1)
    [card] = tb.hand(0)
    tb._move(card, "hand:1")                         # a buggy/malicious table hands it over silently
    tb.players[1].hand[card] = v
    tb.play(1, card)
    r = verify(tb)
    assert not r.ok and any("only the active owner" in m for _, m in r.errors), r.summary()


def test_verifier_rejects_unannounced_reshuffle_cards():
    tb = make_table(3, 2, deck=8)
    tb.deal_public(2, to="discard")
    tb.reshuffle("deck", shuffle=False)
    ev = tb.t_log.events[-1]
    ev.data["cards"] = ev.data["cards"][:-1]
    from test_verifier import rechain
    rechain(tb.t_log)
    r = verify(tb)
    assert not r.ok and any("gather exactly" in m for _, m in r.errors)


@pytest.mark.slow
def test_real_reshuffle_game():
    tb = Table(players=2, threshold=2, deck_size=4)
    tb.setup()
    tb.shuffle_all()
    tb.deal(0, 1)
    tb.deal(1, 1)
    tb.deal_public(2, to="discard")
    tb.reshuffle("deck")                             # 2 real + 2 dummies, real shuffle proofs
    a = tb.deal(0, 1)
    b = tb.deal(1, 1)
    assert not is_dummy(a[0]) and not is_dummy(b[0])
    tb.end()
    r = verify_transcript(tb.t_log)
    assert r.ok and not r.warnings, r.summary()
    assert r.checked["shuffle proof"] == 4
