"""ctypes bindings for the native library (native/mixcards_api.c + ilmx).

Every value crossing the boundary is a ``bytes`` object; see the layout notes at the
top of mixcards_api.c. One library is loaded per deck size.

``bits`` arguments give the coefficient bound of a secret: |coeff| <= 2**bits, with
bits=0 meaning ternary. Contributions are ternary; a replicated-sharing piece is the
sum of n ternary contributions, so it uses ``piece_bits(n)``.
"""

from __future__ import annotations

import ctypes as C
import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

_LIB_DIR = Path(__file__).resolve().parent / "_lib"
MSG_BYTES = 512
ILMX_PATCH = 1      # stamp from patches/ilmx-fixes.patch the library must report
API_VERSION = 1     # must match MC_API_VERSION in native/mixcards_api.c
Q = 4611686018427365377


class ProofError(Exception):
    """A proof failed to generate (should not happen for honest inputs)."""


def piece_bits(n_players: int) -> int:
    """Smallest bits with 2**bits >= n_players (bound for a sum of n ternaries)."""
    return max(0, (n_players - 1).bit_length())


def _lib_path(nv: int) -> Path:
    ext = {"win32": "dll", "darwin": "dylib"}.get(sys.platform, "so")
    return _LIB_DIR / f"mixcards_nv{nv}.{ext}"


@dataclass(frozen=True)
class Sizes:
    n: int
    deck: int
    poly: int
    ct: int
    seed: int
    shuffle_proof: int
    key_proof: int
    dec_proof: int
    flood_bits: int
    kappa: int
    ilmx_patch: int
    api_version: int


_u8p = C.c_char_p
_sz = C.c_size_t
_int = C.c_int


class Native:
    """Wrapper around one compiled library (a fixed deck size)."""

    def __init__(self, nv: int):
        path = _lib_path(nv)
        if not path.exists():
            raise FileNotFoundError(f"{path.name} not built. From the repository root run:  "
                                    f"python native/build.py {nv}")
        self._lib = lib = C.CDLL(str(path))

        sig = {
            "mc_info": (_int, [C.POINTER(C.c_int64)]),
            "mc_selftest": (_int, []),
            "mc_public_a": (None, [_u8p, _u8p]),
            "mc_keygen_contrib": (None, [_u8p, _u8p, _u8p, _u8p]),
            "mc_check_key": (_int, [_u8p, _u8p, _u8p, _u8p, _int]),
            "mc_prove_key": (_int, [_u8p, _u8p, _u8p, _u8p, _int, _u8p, _sz, _u8p]),
            "mc_verify_key": (_int, [_u8p, _u8p, _int, _u8p, _sz, _u8p]),
            "mc_poly_sum": (None, [_u8p, _int, _u8p]),
            "mc_combine_pk": (_int, [_u8p, _u8p, _int, _u8p]),
            "mc_encode_trivial": (None, [_u8p, _u8p]),
            "mc_encrypt": (None, [_u8p, _u8p, _u8p]),
            "mc_shuffle_prove": (_int, [_u8p, _u8p, _u8p, _sz, _u8p, _u8p, _sz,
                                        C.POINTER(C.c_int32)]),
            "mc_shuffle_verify": (_int, [_u8p, _u8p, _u8p, _u8p, _sz, _u8p, _sz]),
            "mc_partial_decrypt": (_int, [_u8p, _u8p, _u8p, _u8p, _int, _u8p, _u8p, _sz,
                                          _u8p, _u8p]),
            "mc_verify_partial": (_int, [_u8p, _u8p, _int, _u8p, _u8p, _u8p, _sz, _u8p]),
            "mc_combine": (_int, [_u8p, _u8p, _int, _u8p, C.POINTER(C.c_int64)]),
            "mc_audit_partial": (_int, [_u8p, _u8p, _u8p, C.POINTER(C.c_int64)]),
        }
        for name, (res, args) in sig.items():
            fn = getattr(lib, name)
            fn.restype, fn.argtypes = res, args

        info = (C.c_int64 * 12)()
        lib.mc_info(info)
        self.sizes = Sizes(*[int(x) for x in info])
        if self.sizes.ilmx_patch != ILMX_PATCH or self.sizes.api_version != API_VERSION:
            raise RuntimeError(f"{path.name} is stale or was built without the ilmx fixes "
                               f"(patch {self.sizes.ilmx_patch}, api {self.sizes.api_version}). "
                               f"Rebuild with: python native/build.py {nv}")
        if self.sizes.deck != nv:
            raise RuntimeError(f"{path.name} was built for {self.sizes.deck} cards, not {nv}")
        rc = lib.mc_selftest()
        if rc:
            raise RuntimeError(f"native self-test failed (code {rc}); build is broken")

    # -------------------------------------------------------------- helpers
    @staticmethod
    def _check(data: bytes, size: int, what: str) -> bytes:
        if not isinstance(data, bytes) or len(data) != size:
            raise ValueError(f"{what}: expected {size} bytes")
        return data

    @staticmethod
    def _buf(n: int):
        return C.create_string_buffer(n)

    # ----------------------------------------------------------------- keys
    def keygen_contrib(self, seed_a: bytes) -> tuple[bytes, bytes, bytes]:
        """Fresh ternary (b, s, e) with b = a*s + e."""
        s = self.sizes
        self._check(seed_a, s.seed, "seed_a")
        b, sk, e = self._buf(s.poly), self._buf(s.poly), self._buf(s.poly)
        self._lib.mc_keygen_contrib(seed_a, b, sk, e)
        return b.raw, sk.raw, e.raw

    def check_key(self, seed_a: bytes, b: bytes, sk: bytes, e: bytes, bits: int = 0) -> bool:
        """Exact check that b == a*sk + e with |sk|, |e| <= 2**bits."""
        p = self.sizes.poly
        if len(b) != p or len(sk) != p or len(e) != p:
            return False
        return self._lib.mc_check_key(seed_a, b, sk, e, bits) == 0

    def prove_key(self, seed_a, b, sk, e, ctx: bytes, bits: int = 0) -> bytes:
        out = self._buf(self.sizes.key_proof)
        if self._lib.mc_prove_key(seed_a, b, sk, e, bits, ctx, len(ctx), out):
            raise ProofError("key proof generation failed")
        return out.raw

    def verify_key(self, seed_a, b, ctx: bytes, proof: bytes, bits: int = 0) -> bool:
        if len(proof) != self.sizes.key_proof or len(b) != self.sizes.poly:
            return False
        return self._lib.mc_verify_key(seed_a, b, bits, ctx, len(ctx), proof) == 0

    def poly_sum(self, polys: list[bytes]) -> bytes:
        for p in polys:
            self._check(p, self.sizes.poly, "poly")
        out = self._buf(self.sizes.poly)
        self._lib.mc_poly_sum(b"".join(polys), len(polys), out)
        return out.raw

    def combine_pk(self, seed_a: bytes, shares: list[bytes]) -> bytes:
        for b in shares:
            self._check(b, self.sizes.poly, "key share")
        out = self._buf(2 * self.sizes.poly)
        if self._lib.mc_combine_pk(seed_a, b"".join(shares), len(shares), out):
            raise ValueError("invalid key share")
        return out.raw

    # ---------------------------------------------------------------- cards
    def encode_trivial(self, msg: bytes) -> bytes:
        self._check(msg, MSG_BYTES, "message")
        out = self._buf(self.sizes.ct)
        self._lib.mc_encode_trivial(msg, out)
        return out.raw

    def encrypt(self, pk: bytes, msg: bytes) -> bytes:
        self._check(msg, MSG_BYTES, "message")
        out = self._buf(self.sizes.ct)
        self._lib.mc_encrypt(pk, msg, out)
        return out.raw

    def shuffle_prove(self, pk: bytes, deck: bytes, ctx: bytes) -> tuple[bytes, bytes, list[int]]:
        """Returns (new_deck, proof, perm) with new_deck[j] = rerandomize(deck[perm[j]])."""
        s = self.sizes
        self._check(deck, s.deck * s.ct, "deck")
        out = self._buf(s.deck * s.ct)
        proof = self._buf(s.shuffle_proof)
        perm = (C.c_int32 * s.deck)()
        if self._lib.mc_shuffle_prove(pk, deck, ctx, len(ctx), out, proof, s.shuffle_proof, perm):
            raise ProofError("shuffle proof generation failed")
        return out.raw, proof.raw, list(perm)

    def shuffle_verify(self, pk: bytes, deck_in: bytes, deck_out: bytes, ctx: bytes, proof: bytes) -> bool:
        s = self.sizes
        if len(deck_in) != s.deck * s.ct or len(deck_out) != s.deck * s.ct:
            return False
        return self._lib.mc_shuffle_verify(pk, deck_in, deck_out, ctx, len(ctx),
                                           proof, len(proof)) == 0

    # --------------------------------------------------------------- reveal
    def partial_decrypt(self, seed_a, b, sk, e, ct: bytes, ctx: bytes, bits: int) -> tuple[bytes, bytes]:
        s = self.sizes
        self._check(ct, s.ct, "ciphertext")
        d, proof = self._buf(s.poly), self._buf(s.dec_proof)
        if self._lib.mc_partial_decrypt(seed_a, b, sk, e, bits, ct, ctx, len(ctx), d, proof):
            raise ProofError("partial decryption proof failed")
        return d.raw, proof.raw

    def verify_partial(self, seed_a, b, ct, d, ctx: bytes, proof: bytes, bits: int) -> bool:
        s = self.sizes
        if len(proof) != s.dec_proof or len(d) != s.poly or len(ct) != s.ct or len(b) != s.poly:
            return False
        return self._lib.mc_verify_partial(seed_a, b, bits, ct, d, ctx, len(ctx), proof) == 0

    def combine(self, ct: bytes, partials: list[bytes]) -> tuple[bytes, int]:
        """Returns (512-byte message, noise). noise must be < q/4 for correctness."""
        msg = self._buf(MSG_BYTES)
        noise = C.c_int64()
        self._lib.mc_combine(ct, b"".join(partials), len(partials), msg, C.byref(noise))
        return msg.raw, noise.value

    def audit_partial(self, ct, d, sk) -> bool:
        noise = C.c_int64()
        return self._lib.mc_audit_partial(ct, d, sk, C.byref(noise)) == 0


@lru_cache(maxsize=None)
def load(nv: int) -> Native:
    return Native(nv)
