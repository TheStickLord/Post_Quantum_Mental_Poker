"""Independent verifier: recheck a whole saved game from its transcript alone.

It trusts nothing the players computed: it checks the hash chain, then replays every
event through a fresh ``GameState`` (the same rules each player's node applies live).
See state.py for the list of checks and the meaning of the report.
"""

from __future__ import annotations

from .state import GameState, Report
from .transcript import Transcript


def verify_transcript(t: Transcript) -> Report:
    """Recheck a whole game, every proof included."""
    if not t.check_chain():
        return Report(errors=[(None, "hash chain is broken (transcript was edited)")])
    if not t.events:
        return Report(errors=[(None, "transcript is empty")])
    state = GameState(t)
    for ev in t.events:
        state.apply(ev)
        if state.stopped:
            break
    return state.report()


__all__ = ["Report", "verify_transcript"]
