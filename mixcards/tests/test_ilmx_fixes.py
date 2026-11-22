"""Each fix in CHANGES_TO_ILMX.md is present in the ilmx tree we build from.

These read vendor/ilmx (fetched and patched by native/build.py) and the built
library, so a future edit or a bad fetch cannot silently drop a fix.
"""

import re
from pathlib import Path

import pytest

from mixcards import load
from mixcards.native import ILMX_PATCH

ROOT = Path(__file__).resolve().parent.parent
VENDOR = ROOT / "vendor" / "ilmx"

pytestmark = pytest.mark.skipif(not (VENDOR / "params.h").exists(),
                                reason="vendor/ilmx not fetched; run python native/build.py")


def src(name: str) -> str:
    return (VENDOR / name).read_text()


def test_library_reports_patch_stamp():
    assert load(4).sizes.ilmx_patch == ILMX_PATCH
    assert "#define MIXCARDS_ILMX_PATCH 1" in src("params.h")


@pytest.mark.parametrize("name", ["mxproof.c", "shortness_proof.c"])
def test_fix1_rejection_sampling_requires_all_bounds(name):
    code = src(name)
    # the fixed loop exit: all three norms joined with &&
    assert re.search(r"polyvec_norm\(y\.s,[^)]*\)\s*<\s*PQMX_DELTA - PQMX_BETA\s*&&\s*"
                     r"polyvec_norm\(y\.e,[^)]*\)\s*<\s*PQMX_DELTA - PQMX_BETA\s*&&\s*"
                     r"polyvec_norm\(y\.em,[^)]*\)\s*<\s*PQMX_DELTA - PQMX_BETA\)", code)
    # and no upstream-style early exit on a single norm
    assert not re.search(r"if\(polyvec_norm\(y\.(s|e|em),[^)]*\)\s*<\s*PQMX_DELTA - PQMX_BETA\)\{\s*break;", code)


def test_fix2_shortness_proof_is_heap_allocated():
    code = src("mxproof.c")
    assert "shortness_proof *shortness_pp = (shortness_proof *) malloc(sizeof(shortness_proof));" in code
    assert "p->sp = (void *) shortness_pp;" in code
    assert "&shortness_p;" not in code and "shortness_proof shortness_p;" not in code


@pytest.mark.parametrize("name", ["params.h", "poly.c"])
def test_fix3_no_32bit_long_shifts(name):
    assert not re.search(r"\b1L\s*<<", src(name))


def test_fix3_values():
    params = src("params.h")
    assert "(1LL<<43)" in params and "(1LL<<47)" in params
    assert "(1LL << 62)-1" in src("poly.c")


def test_fix4_llabs_in_decryption():
    code = src("rlwe.c")
    assert "llabs(montgomery_reduce" in code
    assert not re.search(r"(?<!l)labs\(", code)


def test_fix5_compat_header():
    assert "#define aligned_alloc(alignment, size) malloc(size)" in src("compat.h")


def test_fix6_deck_size_configurable():
    assert re.search(r"#ifndef PQMX_NV\s*\n\s*#define PQMX_NV 10\s*\n\s*#endif", src("params.h"))


def test_wrapper_B_does_not_use_biased_shuffle():
    api = (ROOT / "native" / "mixcards_api.c").read_text()
    assert "shuffle_array" not in api
    assert "unbiased Fisher-Yates" in api


@pytest.mark.slow
def test_wrapper_A_shuffle_proof_is_bound_to_its_context():
    """A valid proof for one game/turn context is rejected under any other context."""
    from mixcards import encode_card
    nat = load(4)
    tb_pk = _joint_key(nat)
    deck = b"".join(nat.encode_trivial(encode_card(v)) for v in range(4))
    out, proof, _ = nat.shuffle_prove(tb_pk, deck, b"game-1|turn-0")
    assert nat.shuffle_verify(tb_pk, deck, out, b"game-1|turn-0", proof)
    assert not nat.shuffle_verify(tb_pk, deck, out, b"game-2|turn-0", proof)


def _joint_key(nat):
    import os
    seed = os.urandom(nat.sizes.seed)
    b, _, _ = nat.keygen_contrib(seed)
    return nat.combine_pk(seed, [b])
