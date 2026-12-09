/*
 * mixcards_api.c -- flat-buffer C API for threshold (t-of-n) mental card games on
 * top of the ilmx lattice mix-net.
 *
 * Derived from PQ_Mental_Poker/native/pqmp_api.c (n-of-n version).  What changed:
 *   - the sigma proofs take a secret/error bound 2^bits instead of assuming ternary,
 *     so they work for *replicated-sharing pieces* s_T = sum_i s_{i,T}, whose
 *     coefficients are bounded by the number of players n;
 *   - helpers to sum polynomials (piece keys, piece secrets) and to check a privately
 *     delivered contribution exactly.
 *
 * Everything crosses the Python boundary as raw byte buffers.  Compiled once per
 * deck size with -DPQMX_NV=<cards>.
 *
 * Representation (little-endian int64 coefficient arrays, N = 4096):
 *   poly              POLYB bytes
 *   ciphertext        (u, v), both NTT domain                    2 * POLYB
 *   public key        (a, B), both NTT domain                    2 * POLYB
 *   piece key b_T     NTT domain                                 POLYB
 *   secret s, e       COEFFICIENT domain, |coeff| <= 2^bits      POLYB each
 *   partial d_T       NTT domain, d_T = u*s_T + f_T              POLYB
 *
 * Proofs:
 *   - shuffle:  ilmx's lattice proof of a re-encryption shuffle.  Its Fiat-Shamir
 *               seed rho is derived from (ctx, pk, in, out).
 *   - contribution / partial decryption: Fiat-Shamir-with-aborts (Lyubashevsky)
 *               proof of knowledge of a short s with B_k = A_k*s + E_k, E_k short.
 *               These are *approximate* (relaxed-soundness) proofs.
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "params.h"
#include "poly.h"
#include "polyvec.h"
#include "reduce.h"
#include "rlwe.h"
#include "comm.h"
#include "mxproof.h"
#include "shortness_proof.h"
#include "fips202.h"
#include "randombytes.h"

/* Refuse to build against an ilmx tree without our fixes (patches/ilmx-fixes.patch). */
#ifndef MIXCARDS_ILMX_PATCH
#error "ilmx sources are not patched: run python native/build.py (see CHANGES_TO_ILMX.md)"
#endif
#if PQMX_DELTA != (1LL << 43) && PQMX_DELTA != (1LL << 47)
#error "unexpected PQMX_DELTA: ilmx sources do not match patches/ilmx-fixes.patch"
#endif

#define MC_API_VERSION 1

#ifdef _WIN32
#define API __declspec(dllexport)
#else
#define API __attribute__((visibility("default")))
#endif

#define N PQMX_N
#define NV PQMX_NV
#define POLYB ((size_t)N * 8)
#define CTB (2 * POLYB)
#define SEEDB PQMX_SYMBYTES
#define RHOB (2 * PQMX_SYMBYTES)

/* ilmx's shortness proof is compiled with -DSHORT, where PQMX_M takes this value */
#define M_MAIN (8 * NV + 4 + PQMX_ETA)
#define M_SHORT (4 * PQMX_LAMBDA + 20 * NV + 3)

/* sigma-protocol parameters */
#define KAPPA 16            /* challenge weight: C(4096,16)*2^16 > 2^160 challenges */
#define FLOOD_BITS 32       /* partial-decryption noise f_i uniform in [-2^32, 2^32) */
#define SIGMA_HASHB 64
#define MAX_REL 2

static const int64_t QQ = PQMX_Q;

/* ------------------------------------------------------------------ helpers */

static void canon(poly *a)
{
    const int64_t half = (QQ - 1) / 2;
    for (int i = 0; i < N; i++) {
        int64_t x = barrett_reduce(a->coeffs[i]);
        if (x > half) x -= QQ;
        if (x < -half) x += QQ;
        a->coeffs[i] = x;
    }
}

static void to_ntt(poly *r, const poly *a) { *r = *a; poly_ntt(r); canon(r); }

static void to_coeff(poly *r, const poly *a)
{
    *r = *a;
    poly_invntt_tomont(r);
    poly_reduce_mont(r);
    canon(r);
}

/* r = a*b for NTT-domain a, b */
static void mul_ntt(poly *r, const poly *a, const poly *b)
{
    poly_basemul_montgomery(r, a, b);
    poly_tomont(r);
    canon(r);
}

static void add_c(poly *r, const poly *a, const poly *b) { poly_add(r, a, b); canon(r); }
static void sub_c(poly *r, const poly *a, const poly *b) { poly_sub(r, a, b); canon(r); }

static int64_t norm_inf(const poly *a)
{
    int64_t m = 0;
    for (int i = 0; i < N; i++) {
        int64_t x = a->coeffs[i] < 0 ? -a->coeffs[i] : a->coeffs[i];
        if (x > m) m = x;
    }
    return m;
}

static void load(poly *p, const uint8_t *b) { memcpy(p->coeffs, b, POLYB); }
static void store(uint8_t *b, const poly *p) { memcpy(b, p->coeffs, POLYB); }

static int is_canonical(const poly *a)
{
    const int64_t half = (QQ - 1) / 2;
    for (int i = 0; i < N; i++)
        if (a->coeffs[i] > half || a->coeffs[i] < -half) return 0;
    return 1;
}

static void public_a(poly *a, const uint8_t seed_a[SEEDB])
{
    poly_uniform(a, seed_a, 0);
    poly_ntt(a);
    canon(a);
}

/* uniform in [-2^bits, 2^bits) */
static void sample_wide(poly *r, int bits)
{
    uint8_t *buf = (uint8_t *)malloc(POLYB);
    randombytes(buf, POLYB);
    uint64_t mask = (bits + 1 >= 64) ? ~0ULL : ((1ULL << (bits + 1)) - 1);
    for (int i = 0; i < N; i++) {
        uint64_t t;
        memcpy(&t, buf + 8 * i, 8);
        r->coeffs[i] = (int64_t)(t & mask) - ((int64_t)1 << bits);
    }
    free(buf);
}

/* unbiased integer in [0, bound) */
static uint32_t rand_below(uint32_t bound)
{
    uint32_t lim = UINT32_MAX - (UINT32_MAX % bound);
    uint32_t x;
    do { randombytes((uint8_t *)&x, 4); } while (x >= lim);
    return x % bound;
}

/* sparse ternary challenge, Dilithium-style SampleInBall, coefficient domain */
static void sample_challenge(poly *c, const uint8_t hash[SIGMA_HASHB])
{
    keccak_state st;
    uint8_t buf[8], b[2];
    memset(c, 0, sizeof(poly));
    shake256_init(&st);
    shake256_absorb(&st, (const uint8_t *)"MIXCARDS-chal", 13);
    shake256_absorb(&st, hash, SIGMA_HASHB);
    shake256_finalize(&st);
    shake256_squeeze(buf, 8, &st);
    uint64_t signs;
    memcpy(&signs, buf, 8);
    for (int i = N - KAPPA; i < N; i++) {
        uint32_t j;
        do {
            shake256_squeeze(b, 2, &st);
            j = ((uint32_t)b[0] | ((uint32_t)b[1] << 8)) & 0x1FFF; /* 13 bits */
        } while (j > (uint32_t)i);
        c->coeffs[i] = c->coeffs[j];
        c->coeffs[j] = (signs & 1) ? -1 : 1;
        signs >>= 1;
    }
}

/* r = c*x in Z[X]/(X^N+1), coefficient domain, c sparse ternary.  Exact (no mod). */
static void sparse_mul(poly *r, const poly *c, const poly *x)
{
    memset(r, 0, sizeof(poly));
    for (int p = 0; p < N; p++) {
        int64_t sc = c->coeffs[p];
        if (!sc) continue;
        for (int t = 0; t < N; t++) {
            int idx = t + p;
            int64_t v = sc * x->coeffs[t];
            if (idx >= N) { idx -= N; v = -v; }
            r->coeffs[idx] += v;
        }
    }
}

static void hash_u64(keccak_state *st, uint64_t v) { shake256_absorb(st, (uint8_t *)&v, 8); }

/* -------------------------------------------------------------- info/tests */

/* out[0..9] sizes and parameters, out[10] ilmx patch stamp, out[11] API version */
API int mc_info(int64_t out[12])
{
    out[10] = MIXCARDS_ILMX_PATCH;
    out[11] = MC_API_VERSION;
    out[0] = N;
    out[1] = NV;
    out[2] = (int64_t)POLYB;
    out[3] = (int64_t)CTB;
    out[4] = SEEDB;
    out[5] = 0; /* filled below */
    out[6] = (int64_t)(SIGMA_HASHB + 2 * POLYB);       /* key proof size */
    out[7] = (int64_t)(SIGMA_HASHB + 3 * POLYB);       /* partial-decryption proof size */
    out[8] = FLOOD_BITS;
    out[9] = KAPPA;
    {
        size_t s = 0;
        s += PQMX_SYMBYTES + PQMX_ETA * POLYB + (PQMX_MU + M_MAIN) * POLYB
             + (PQMX_LAMBDA + PQMX_MU + M_MAIN) * POLYB;
        s += PQMX_SYMBYTES + POLYB + (PQMX_MU + M_SHORT) * POLYB
             + (PQMX_LAMBDA + PQMX_MU + M_SHORT) * POLYB;
        out[5] = (int64_t)s;
    }
    return 0;
}

/* Checks our domain conversions and multiplication against a schoolbook product. */
API int mc_selftest(void)
{
    poly a, b, an, bn, pn, p, ref;
    uint8_t seed[SEEDB];
    randombytes(seed, SEEDB);
    poly_nonuniform(&a, 0x80, seed, 1);
    poly_nonuniform(&b, 0x80, seed, 2);
    to_ntt(&an, &a);
    to_coeff(&p, &an);
    if (memcmp(&p, &a, sizeof(poly))) return 1;          /* ntt round trip */
    to_ntt(&bn, &b);
    mul_ntt(&pn, &an, &bn);
    to_coeff(&p, &pn);
    memset(&ref, 0, sizeof(ref));
    for (int i = 0; i < N; i++) if (a.coeffs[i])
        for (int j = 0; j < N; j++) {
            int k = i + j; int64_t v = a.coeffs[i] * b.coeffs[j];
            if (k >= N) { k -= N; v = -v; }
            ref.coeffs[k] += v;
        }
    if (memcmp(&p, &ref, sizeof(poly))) return 2;         /* product matches */
    poly c, cs;
    uint8_t h[SIGMA_HASHB] = {1, 2, 3};
    sample_challenge(&c, h);
    int w = 0;
    for (int i = 0; i < N; i++) w += c.coeffs[i] != 0;
    if (w != KAPPA) return 3;
    sparse_mul(&cs, &c, &a);
    poly cn; to_ntt(&cn, &c); mul_ntt(&pn, &cn, &an); to_coeff(&p, &pn);
    if (memcmp(&p, &cs, sizeof(poly))) return 4;          /* sparse mul == ntt mul */
    return 0;
}

/* --------------------------------------------------------------------- keys */

API void mc_public_a(const uint8_t seed_a[SEEDB], uint8_t *a_out)
{
    poly a; public_a(&a, seed_a); store(a_out, &a);
}

API int mc_combine_pk(const uint8_t seed_a[SEEDB], const uint8_t *bs, int n, uint8_t *pk_out)
{
    poly a, b, bi;
    if (n < 1) return 1;
    public_a(&a, seed_a);
    memset(&b, 0, sizeof(b));
    for (int i = 0; i < n; i++) {
        load(&bi, bs + (size_t)i * POLYB);
        if (!is_canonical(&bi)) return 2;
        add_c(&b, &b, &bi);
    }
    store(pk_out, &a);
    store(pk_out + POLYB, &b);
    return 0;
}

/* ------------------------------------------------------------- encryption */

/* Publicly checkable "encryption" with zero randomness: (0, m).  The first shuffle
 * re-randomizes it, so the initial deck needs no proof at all. */
API void mc_encode_trivial(const uint8_t msg[PQMX_INDCPA_MSGBYTES], uint8_t *ct_out)
{
    poly m, v, u;
    poly_frommsg(&m, msg);
    to_ntt(&v, &m);
    memset(&u, 0, sizeof(u));
    store(ct_out, &u);
    store(ct_out + POLYB, &v);
}

API void mc_encrypt(const uint8_t *pk, const uint8_t msg[PQMX_INDCPA_MSGBYTES], uint8_t *ct_out)
{
    poly pkp[2], m;
    rlwecp cp; rlwernd rnd;
    load(&pkp[0], pk); load(&pkp[1], pk + POLYB);
    poly_frommsg(&m, msg);
    rlwe_enc(&cp, &m, pkp, &rnd);
    canon(&cp.u); canon(&cp.v);
    store(ct_out, &cp.u); store(ct_out + POLYB, &cp.v);
}

/* ---------------------------------------------------------------- shuffle */

static void derive_rho(uint8_t rho[RHOB], const uint8_t *ctx, size_t ctxlen,
                       const uint8_t *pk, const uint8_t *in, const uint8_t *out)
{
    keccak_state st;
    shake256_init(&st);
    shake256_absorb(&st, (const uint8_t *)"MIXCARDS-shuffle-v1", 19);
    hash_u64(&st, NV);
    hash_u64(&st, ctxlen);
    shake256_absorb(&st, ctx, ctxlen);
    shake256_absorb(&st, pk, 2 * POLYB);
    shake256_absorb(&st, in, (size_t)NV * CTB);
    shake256_absorb(&st, out, (size_t)NV * CTB);
    shake256_finalize(&st);
    shake256_squeeze(rho, RHOB, &st);
}

/* ilmx's proof wants the public key in the coefficient-Montgomery form its test uses */
static void pk_for_proof(poly pkc[2], const uint8_t *pk)
{
    load(&pkc[0], pk); load(&pkc[1], pk + POLYB);
    polyvec_invntt_tomont(pkc, 2);
    polyvec_reduce_mont(pkc, 2);
}

#define PUT(ptr, n) do { memcpy(w, (ptr), (n)); w += (n); } while (0)
#define GET(ptr, n) do { memcpy((ptr), r, (n)); r += (n); } while (0)

static void free_proof(proof *p)
{
    shortness_proof *sp = (shortness_proof *)p->sp;
    if (sp) {
        free(sp->t->t0); free(sp->t->tm); free(sp->t);
        free(sp->z.s); free(sp->z.e); free(sp->z.em);
        free(sp);
    }
    if (p->t) { free(p->t->t0); free(p->t->tm); free(p->t); }
    free(p->z.s); free(p->z.e); free(p->z.em);
}

static size_t shuffle_proof_size(void) { int64_t i[10]; mc_info(i); return (size_t)i[5]; }

static void serialize_proof(uint8_t *w, const proof *p)
{
    const shortness_proof *sp = (const shortness_proof *)p->sp;
    PUT(p->hash, PQMX_SYMBYTES);
    PUT(p->h, PQMX_ETA * POLYB);
    PUT(p->t->t0, PQMX_MU * POLYB);
    PUT(p->t->tm, M_MAIN * POLYB);
    PUT(p->z.s, PQMX_LAMBDA * POLYB);
    PUT(p->z.e, PQMX_MU * POLYB);
    PUT(p->z.em, M_MAIN * POLYB);
    PUT(sp->hash, PQMX_SYMBYTES);
    PUT(&sp->h, POLYB);
    PUT(sp->t->t0, PQMX_MU * POLYB);
    PUT(sp->t->tm, M_SHORT * POLYB);
    PUT(sp->z.s, PQMX_LAMBDA * POLYB);
    PUT(sp->z.e, PQMX_MU * POLYB);
    PUT(sp->z.em, M_SHORT * POLYB);
}

static void deserialize_proof(proof *p, const uint8_t *r)
{
    shortness_proof *sp = (shortness_proof *)calloc(1, sizeof(shortness_proof));
    memset(p, 0, sizeof(*p));
    p->sp = sp;
    p->t = (comm *)calloc(1, sizeof(comm));
    p->t->t0 = (poly *)malloc(PQMX_MU * POLYB);
    p->t->tm = (poly *)malloc(M_MAIN * POLYB);
    p->z.s = (poly *)malloc(PQMX_LAMBDA * POLYB);
    p->z.e = (poly *)malloc(PQMX_MU * POLYB);
    p->z.em = (poly *)malloc(M_MAIN * POLYB);
    sp->t = (comm *)calloc(1, sizeof(comm));
    sp->t->t0 = (poly *)malloc(PQMX_MU * POLYB);
    sp->t->tm = (poly *)malloc(M_SHORT * POLYB);
    sp->z.s = (poly *)malloc(PQMX_LAMBDA * POLYB);
    sp->z.e = (poly *)malloc(PQMX_MU * POLYB);
    sp->z.em = (poly *)malloc(M_SHORT * POLYB);
    GET(p->hash, PQMX_SYMBYTES);
    GET(p->h, PQMX_ETA * POLYB);
    GET(p->t->t0, PQMX_MU * POLYB);
    GET(p->t->tm, M_MAIN * POLYB);
    GET(p->z.s, PQMX_LAMBDA * POLYB);
    GET(p->z.e, PQMX_MU * POLYB);
    GET(p->z.em, M_MAIN * POLYB);
    GET(sp->hash, PQMX_SYMBYTES);
    GET(&sp->h, POLYB);
    GET(sp->t->t0, PQMX_MU * POLYB);
    GET(sp->t->tm, M_SHORT * POLYB);
    GET(sp->z.s, PQMX_LAMBDA * POLYB);
    GET(sp->z.e, PQMX_MU * POLYB);
    GET(sp->z.em, M_SHORT * POLYB);
}

/*
 * Permute and re-randomize `in` (NV ciphertexts) into `out`, and prove it.
 * perm_out (optional, may be NULL) receives the secret permutation: out[j] = in[perm[j]].
 * Returns 0 on success.
 */
API int mc_shuffle_prove(const uint8_t *pk, const uint8_t *in, const uint8_t *ctx, size_t ctxlen,
                           uint8_t *out, uint8_t *proof_out, size_t proof_cap, int32_t *perm_out)
{
    size_t need = shuffle_proof_size();
    if (proof_cap < need) return 1;

    poly pkn[2], pkc[2];
    load(&pkn[0], pk); load(&pkn[1], pk + POLYB);

    int64_t pi[NV];
    for (int j = 0; j < NV; j++) pi[j] = j + 1;            /* ilmx uses 1-based indices */
    for (int i = NV - 1; i > 0; i--) {                     /* unbiased Fisher-Yates */
        int j = (int)rand_below((uint32_t)i + 1);
        int64_t t = pi[i]; pi[i] = pi[j]; pi[j] = t;
    }

    rlwecp *outc = (rlwecp *)malloc(NV * sizeof(rlwecp));
    rlwecp *reenc = (rlwecp *)malloc(NV * sizeof(rlwecp));
    rlwernd *rnd = (rlwernd *)malloc(NV * sizeof(rlwernd));
    poly zero;
    memset(&zero, 0, sizeof(zero));
    for (int j = 0; j < NV; j++) {
        const uint8_t *src = in + (size_t)(pi[j] - 1) * CTB;
        rlwe_enc(&reenc[j], &zero, pkn, &rnd[j]);
        load(&outc[j].u, src); load(&outc[j].v, src + POLYB);
        add_c(&outc[j].u, &outc[j].u, &reenc[j].u);
        add_c(&outc[j].v, &outc[j].v, &reenc[j].v);
        store(out + (size_t)j * CTB, &outc[j].u);
        store(out + (size_t)j * CTB + POLYB, &outc[j].v);
        if (perm_out) perm_out[j] = (int32_t)(pi[j] - 1);
    }

    uint8_t rho[RHOB];
    derive_rho(rho, ctx, ctxlen, pk, in, out);
    pk_for_proof(pkc, pk);

    proof p;
    memset(&p, 0, sizeof(p));
    mx_proof(&p, rho, pkc, rnd, outc, reenc, pi);
    serialize_proof(proof_out, &p);
    free_proof(&p);

    memset(rnd, 0, NV * sizeof(rlwernd));
    memset(pi, 0, sizeof(pi));
    free(outc); free(reenc); free(rnd);
    return 0;
}

/* Returns 0 if the proof verifies. */
API int mc_shuffle_verify(const uint8_t *pk, const uint8_t *in, const uint8_t *out,
                            const uint8_t *ctx, size_t ctxlen, const uint8_t *prf, size_t prflen)
{
    if (prflen != shuffle_proof_size()) return 2;
    rlwecp *inc = (rlwecp *)malloc(NV * sizeof(rlwecp));
    rlwecp *outc = (rlwecp *)malloc(NV * sizeof(rlwecp));
    for (int j = 0; j < NV; j++) {
        load(&inc[j].u, in + (size_t)j * CTB);  load(&inc[j].v, in + (size_t)j * CTB + POLYB);
        load(&outc[j].u, out + (size_t)j * CTB); load(&outc[j].v, out + (size_t)j * CTB + POLYB);
        if (!is_canonical(&outc[j].u) || !is_canonical(&outc[j].v)) { free(inc); free(outc); return 3; }
    }
    uint8_t rho[RHOB];
    poly pkc[2];
    derive_rho(rho, ctx, ctxlen, pk, in, out);
    pk_for_proof(pkc, pk);

    proof p;
    deserialize_proof(&p, prf);
    int res = mx_proof_verify(&p, rho, pkc, inc, outc);
    free_proof(&p);
    free(inc); free(outc);
    return res ? 1 : 0;
}

/* ------------------------------------------- sigma proofs (contribution/partial) */

/*
 * Statement: B_k = A_k * s + E_k (k = 1..K) with |s| <= 2^sbits, |E_k| <= 2^ebits_k.
 * Bounds are powers of two; bits = 0 means "ternary" (|x| <= 1).
 */
typedef struct {
    poly A;       /* NTT domain */
    poly B;       /* NTT domain */
    int ebits;
} relation;

static int64_t bound(int bits) { return (int64_t)1 << bits; }
/* masking width: 2 * N * KAPPA * bound, so each vector passes rejection w.p. ~e^-1/2 */
static int dbits(int bits) { return 1 + 12 + 4 + bits; }
static int64_t zlimit(int bits) { return bound(dbits(bits)) - KAPPA * bound(bits); }

static void sigma_hash(uint8_t out[SIGMA_HASHB], const char *tag, const uint8_t *ctx, size_t ctxlen,
                       int sbits, const relation *rel, int K, const poly *w)
{
    keccak_state st;
    shake256_init(&st);
    shake256_absorb(&st, (const uint8_t *)tag, strlen(tag));
    hash_u64(&st, ctxlen);
    shake256_absorb(&st, ctx, ctxlen);
    hash_u64(&st, (uint64_t)sbits);
    hash_u64(&st, (uint64_t)K);
    for (int k = 0; k < K; k++) {
        hash_u64(&st, (uint64_t)rel[k].ebits);
        shake256_absorb(&st, (const uint8_t *)rel[k].A.coeffs, POLYB);
        shake256_absorb(&st, (const uint8_t *)rel[k].B.coeffs, POLYB);
        shake256_absorb(&st, (const uint8_t *)w[k].coeffs, POLYB);
    }
    shake256_finalize(&st);
    shake256_squeeze(out, SIGMA_HASHB, &st);
}

/* proof layout: hash || z_s || z_1 .. z_K   (z's in coefficient domain) */
static int sigma_prove(uint8_t *prf, const char *tag, const uint8_t *ctx, size_t ctxlen,
                       int sbits, const relation *rel, int K, const poly *s, const poly *E)
{
    poly ys, y[MAX_REL], w[MAX_REL], ysn, t, c, cs, zs, z[MAX_REL];
    uint8_t h[SIGMA_HASHB];
    for (int attempt = 0; attempt < 1000; attempt++) {
        sample_wide(&ys, dbits(sbits));
        to_ntt(&ysn, &ys);
        for (int k = 0; k < K; k++) {
            sample_wide(&y[k], dbits(rel[k].ebits));
            mul_ntt(&w[k], &rel[k].A, &ysn);
            to_ntt(&t, &y[k]);
            add_c(&w[k], &w[k], &t);
        }
        sigma_hash(h, tag, ctx, ctxlen, sbits, rel, K, w);
        sample_challenge(&c, h);
        sparse_mul(&cs, &c, s);
        poly_add(&zs, &ys, &cs);
        int ok = norm_inf(&zs) < zlimit(sbits);
        for (int k = 0; ok && k < K; k++) {
            sparse_mul(&t, &c, &E[k]);
            poly_add(&z[k], &y[k], &t);
            ok = norm_inf(&z[k]) < zlimit(rel[k].ebits);
        }
        if (!ok) continue;
        uint8_t *w8 = prf;
        memcpy(w8, h, SIGMA_HASHB); w8 += SIGMA_HASHB;
        store(w8, &zs); w8 += POLYB;
        for (int k = 0; k < K; k++) { store(w8, &z[k]); w8 += POLYB; }
        memset(&ys, 0, sizeof ys); memset(y, 0, sizeof y);
        return 0;
    }
    return 1;
}

static int sigma_verify(const uint8_t *prf, const char *tag, const uint8_t *ctx, size_t ctxlen,
                        int sbits, const relation *rel, int K)
{
    poly zs, zsn, z, t, c, cn, w[MAX_REL];
    uint8_t h[SIGMA_HASHB];
    const uint8_t *r = prf + SIGMA_HASHB;
    load(&zs, r); r += POLYB;
    if (norm_inf(&zs) >= zlimit(sbits)) return 1;
    sample_challenge(&c, prf);
    to_ntt(&cn, &c);
    to_ntt(&zsn, &zs);
    for (int k = 0; k < K; k++) {
        load(&z, r); r += POLYB;
        if (norm_inf(&z) >= zlimit(rel[k].ebits)) return 1;
        mul_ntt(&w[k], &rel[k].A, &zsn);            /* A z_s + z_k - c B */
        to_ntt(&t, &z);
        add_c(&w[k], &w[k], &t);
        mul_ntt(&t, &rel[k].B, &cn);
        sub_c(&w[k], &w[k], &t);
    }
    sigma_hash(h, tag, ctx, ctxlen, sbits, rel, K, w);
    return memcmp(h, prf, SIGMA_HASHB) ? 1 : 0;
}

static int bounded(const poly *a, int bits) { return norm_inf(a) <= bound(bits); }
static int bits_ok(int bits) { return bits >= 0 && bits <= 8; }

/* ------------------------------------------------- contributions (key generation) */

/* Fresh ternary contribution: b = a*s + e. */
API void mc_keygen_contrib(const uint8_t seed_a[SEEDB], uint8_t *b_out, uint8_t *s_out, uint8_t *e_out)
{
    poly a, s, e, sn, en, b;
    uint8_t seed[SEEDB];
    randombytes(seed, SEEDB);           /* private seed, independent of seed_a */
    public_a(&a, seed_a);
    poly_nonuniform(&s, 0x80, seed, 0);
    poly_nonuniform(&e, 0x80, seed, 1);
    to_ntt(&sn, &s);
    to_ntt(&en, &e);
    mul_ntt(&b, &a, &sn);
    add_c(&b, &b, &en);
    store(b_out, &b); store(s_out, &s); store(e_out, &e);
    memset(seed, 0, SEEDB); memset(&s, 0, sizeof s); memset(&e, 0, sizeof e);
}

/* Exact check b == a*s + e with |s|,|e| <= 2^bits.  Used by a holder on a privately
 * delivered contribution (bits=0), and for the end-of-game audit of a piece. */
API int mc_check_key(const uint8_t seed_a[SEEDB], const uint8_t *b, const uint8_t *s, const uint8_t *e, int bits)
{
    poly a, sp, ep, sn, en, bb, bref;
    if (!bits_ok(bits)) return 3;
    public_a(&a, seed_a);
    load(&sp, s); load(&ep, e); load(&bb, b);
    if (!bounded(&sp, bits) || !bounded(&ep, bits)) return 2;
    to_ntt(&sn, &sp); to_ntt(&en, &ep);
    mul_ntt(&bref, &a, &sn);
    add_c(&bref, &bref, &en);
    if (!is_canonical(&bb)) return 1;
    return memcmp(&bb, &bref, sizeof(poly)) ? 1 : 0;
}

/* Proof of knowledge of short (s, e) with b = a*s + e.  Blocks rogue-key attacks. */
API int mc_prove_key(const uint8_t seed_a[SEEDB], const uint8_t *b, const uint8_t *s, const uint8_t *e,
                     int bits, const uint8_t *ctx, size_t ctxlen, uint8_t *prf)
{
    relation rel[1];
    poly sp, E[1];
    if (!bits_ok(bits)) return 3;
    public_a(&rel[0].A, seed_a);
    load(&rel[0].B, b); rel[0].ebits = bits;
    load(&sp, s); load(&E[0], e);
    if (!bounded(&sp, bits) || !bounded(&E[0], bits)) return 2;
    int r = sigma_prove(prf, "MIXCARDS-key-v1", ctx, ctxlen, bits, rel, 1, &sp, E);
    memset(&sp, 0, sizeof sp); memset(E, 0, sizeof E);
    return r;
}

API int mc_verify_key(const uint8_t seed_a[SEEDB], const uint8_t *b, int bits,
                      const uint8_t *ctx, size_t ctxlen, const uint8_t *prf)
{
    relation rel[1];
    if (!bits_ok(bits)) return 3;
    public_a(&rel[0].A, seed_a);
    load(&rel[0].B, b); rel[0].ebits = bits;
    if (!is_canonical(&rel[0].B)) return 2;
    return sigma_verify(prf, "MIXCARDS-key-v1", ctx, ctxlen, bits, rel, 1);
}

/* out = sum of n polys (any domain; the NTT is linear).  Integer sum, then canonical. */
API void mc_poly_sum(const uint8_t *ps, int n, uint8_t *out)
{
    poly acc, p;
    memset(&acc, 0, sizeof acc);
    for (int i = 0; i < n; i++) {
        load(&p, ps + (size_t)i * POLYB);
        poly_add(&acc, &acc, &p);
        canon(&acc);
    }
    store(out, &acc);
}

/* ------------------------------------------------------ partial decryption */

/* d = u*s_T + f with fresh flooding noise f; the proof ties d to the piece key
 * b_T = a*s_T + e_T, whose secret and error are bounded by 2^bits. */
API int mc_partial_decrypt(const uint8_t seed_a[SEEDB], const uint8_t *b, const uint8_t *s, const uint8_t *e,
                           int bits, const uint8_t *ct, const uint8_t *ctx, size_t ctxlen,
                           uint8_t *d_out, uint8_t *prf)
{
    relation rel[2];
    poly sp, sn, E[2], fn, d;
    if (!bits_ok(bits)) return 3;
    public_a(&rel[0].A, seed_a);
    load(&rel[0].B, b); rel[0].ebits = bits;
    load(&rel[1].A, ct);                 /* u */
    rel[1].ebits = FLOOD_BITS;
    load(&sp, s); load(&E[0], e);
    if (!bounded(&sp, bits) || !bounded(&E[0], bits)) return 2;
    sample_wide(&E[1], FLOOD_BITS);
    to_ntt(&sn, &sp);
    mul_ntt(&d, &rel[1].A, &sn);
    to_ntt(&fn, &E[1]);
    add_c(&d, &d, &fn);
    rel[1].B = d;
    store(d_out, &d);
    int r = sigma_prove(prf, "MIXCARDS-dec-v1", ctx, ctxlen, bits, rel, 2, &sp, E);
    memset(&sp, 0, sizeof sp); memset(&sn, 0, sizeof sn); memset(E, 0, sizeof E);
    return r;
}

API int mc_verify_partial(const uint8_t seed_a[SEEDB], const uint8_t *b, int bits, const uint8_t *ct,
                          const uint8_t *d, const uint8_t *ctx, size_t ctxlen, const uint8_t *prf)
{
    relation rel[2];
    if (!bits_ok(bits)) return 3;
    public_a(&rel[0].A, seed_a);
    load(&rel[0].B, b); rel[0].ebits = bits;
    load(&rel[1].A, ct);
    load(&rel[1].B, d); rel[1].ebits = FLOOD_BITS;
    if (!is_canonical(&rel[0].B) || !is_canonical(&rel[1].B)) return 2;
    return sigma_verify(prf, "MIXCARDS-dec-v1", ctx, ctxlen, bits, rel, 2);
}

/* m = round(v - sum d_T).  noise_out = max distance from a clean 0 or q/2 coefficient. */
API int mc_combine(const uint8_t *ct, const uint8_t *ds, int n,
                   uint8_t msg_out[PQMX_INDCPA_MSGBYTES], int64_t *noise_out)
{
    poly res, d, c;
    load(&res, ct + POLYB);
    for (int i = 0; i < n; i++) {
        load(&d, ds + (size_t)i * POLYB);
        sub_c(&res, &res, &d);
    }
    to_coeff(&c, &res);
    int64_t worst = 0, half = (QQ + 1) / 2;
    for (int j = 0; j < N; j++) {
        int64_t t = c.coeffs[j] < 0 ? -c.coeffs[j] : c.coeffs[j];
        int bit = t >= QQ / 4;
        int64_t dist = bit ? (t > half ? t - half : half - t) : t;
        if (dist > worst) worst = dist;
        c.coeffs[j] = bit;
    }
    poly_tomsg(msg_out, &c);
    if (noise_out) *noise_out = worst;
    return 0;
}

/* End-of-game audit: is d - u*s_T a short (flooding-sized) polynomial? */
API int mc_audit_partial(const uint8_t *ct, const uint8_t *d, const uint8_t *s, int64_t *noise_out)
{
    poly u, dd, sp, sn, t, f;
    load(&u, ct); load(&dd, d); load(&sp, s);
    to_ntt(&sn, &sp);
    mul_ntt(&t, &u, &sn);
    sub_c(&t, &dd, &t);
    to_coeff(&f, &t);
    int64_t nf = norm_inf(&f);
    if (noise_out) *noise_out = nf;
    return nf <= bound(FLOOD_BITS) ? 0 : 1;
}
