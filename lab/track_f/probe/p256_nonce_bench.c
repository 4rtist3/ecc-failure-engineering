/* Track F: P-256 scalar-multiplication timing with a CONTROLLED nonce (negative control).
 *
 * Usage: p256_nonce_bench <ct|nct> <trials> <noncefile>   one JSONL line per nonce
 *        p256_nonce_bench timer                           self-calibration, one JSON line
 *        p256_nonce_bench meta                            openssl/curve/counter, one JSON line
 *
 * <noncefile> holds one hex nonce per line (big endian). For every nonce k the bench times the
 * scalar multiplication k*G (P-256 generator) <trials> times, keeps the MIN (same estimator as
 * probe.c) and emits the affine x of k*G so the caller can check the backend against an independent
 * implementation. The nonce itself is never printed: it is the secret of this experiment.
 *
 *   ct  : EC_POINT_mul(group, R, NULL, G, k, ctx) — OpenSSL's own constant-time scalar
 *         multiplication (single-point path; the generator multiplier is left NULL on purpose so the
 *         precomputed-generator path is not used). This is the CORRECT P-256 backend the negative
 *         control is about.
 *   nct : textbook double-and-add built from EC_POINT_add / EC_POINT_dbl, branching on the scalar
 *         bit and looping over the scalar's own bit length — deliberately NOT constant time. It
 *         exists only to show that the SAME pipeline does see a class-dependent difference on real
 *         P-256 arithmetic when the implementation is naive. It is not a CVE reproduction.
 *
 * Clock: clock_gettime(CLOCK_MONOTONIC), unit = ns, exactly like probe.c. Never rdtsc.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#define GET_AFFINE(g, p, x, y, ctx) EC_POINT_get_affine_coordinates((g), (p), (x), (y), (ctx))
#else
#define GET_AFFINE(g, p, x, y, ctx) EC_POINT_get_affine_coordinates_GFp((g), (p), (x), (y), (ctx))
#endif

static const char *TIMER_NAME = "clock_gettime(CLOCK_MONOTONIC)";

static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* Same measurement as probe.c: median of the smallest increments THIS clock shows to C code. */
static double self_resolution_ns(void) {
  enum { MAXI = 256 };
  uint64_t incs[MAXI];
  int n = 0;
  uint64_t prev = now_ns();
  for (long i = 0; i < 8000000 && n < MAXI; i++) {
    uint64_t cur = now_ns();
    if (cur > prev) { incs[n++] = cur - prev; prev = cur; }
  }
  if (n == 0) return 1.0;
  for (int i = 1; i < n; i++) {
    uint64_t key = incs[i];
    int j = i - 1;
    while (j >= 0 && incs[j] > key) { incs[j + 1] = incs[j]; j--; }
    incs[j + 1] = key;
  }
  double m = (double)incs[n / 2];
  if (n % 2 == 0) m = (m + (double)incs[n / 2 - 1]) / 2.0;
  return m;
}

/* NOT constant time: the branch depends on the secret scalar bit and the loop length on its bit
 * length, exactly like a naive textbook implementation. */
static int mul_nct(const EC_GROUP *g, EC_POINT *r, const EC_POINT *gen, const BIGNUM *k, BN_CTX *ctx) {
  if (!EC_POINT_set_to_infinity(g, r)) return 0;
  int bits = BN_num_bits(k); /* data-dependent loop length */
  for (int i = bits - 1; i >= 0; i--) {
    if (!EC_POINT_dbl(g, r, r, ctx)) return 0;          /* r = 2r (infinity stays infinity) */
    if (BN_is_bit_set(k, i)) {                          /* data-dependent branch */
      if (!EC_POINT_add(g, r, r, gen, ctx)) return 0;   /* r = r + G */
    }
  }
  return 1;
}

int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "timer") == 0) {
    printf("{\"timer\":\"%s\",\"resolution_ns\":%.2f,\"resolution_method\":\"measured in C: median of smallest observed increments\"}\n",
           TIMER_NAME, self_resolution_ns());
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "meta") == 0) {
    printf("{\"openssl\":\"%s\",\"curve\":\"P-256 (NID_X9_62_prime256v1)\",\"counter\":\"%s\"}\n",
           OpenSSL_version(OPENSSL_VERSION), TIMER_NAME);
    return 0;
  }
  if (argc != 4) { fprintf(stderr, "usage: p256_nonce_bench <ct|nct> <trials> <noncefile>\n"); return 2; }

  int ct = strcmp(argv[1], "ct") == 0;
  if (!ct && strcmp(argv[1], "nct") != 0) { fprintf(stderr, "mode must be ct or nct\n"); return 2; }
  int trials = atoi(argv[2]);
  if (trials < 1) { fprintf(stderr, "trials must be >= 1\n"); return 2; }

  BN_CTX *ctx = BN_CTX_new();
  EC_GROUP *g = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
  if (!ctx || !g) { ERR_print_errors_fp(stderr); return 3; }
  const EC_POINT *gen = EC_GROUP_get0_generator(g);
  EC_POINT *R = EC_POINT_new(g);
  BIGNUM *x = BN_new(), *y = BN_new();
  if (!gen || !R || !x || !y) { ERR_print_errors_fp(stderr); return 3; }

  FILE *f = fopen(argv[3], "r");
  if (!f) { fprintf(stderr, "cannot open nonce file %s\n", argv[3]); return 2; }
  char line[512];
  size_t idx = 0;
  while (fgets(line, sizeof line, f)) {
    if (line[0] == '\n' || line[0] == '\r' || line[0] == '\0') continue;
    BIGNUM *k = NULL;
    if (!BN_hex2bn(&k, line) || BN_is_zero(k)) { fprintf(stderr, "bad nonce at line %zu\n", idx); return 2; }
    uint64_t best = ~0ull;
    for (int t = 0; t < trials; t++) {
      if (!EC_POINT_set_to_infinity(g, R)) { ERR_print_errors_fp(stderr); return 3; } /* setup, untimed */
      uint64_t a = now_ns();
      /* r = q*m with the generator multiplier left NULL: OpenSSL's single-point (constant-time) path */
      int ok = ct ? EC_POINT_mul(g, R, NULL, gen, k, ctx) : mul_nct(g, R, gen, k, ctx);
      uint64_t d = now_ns() - a;
      if (!ok) { ERR_print_errors_fp(stderr); return 3; }
      if (d < best) best = d;
    }
    if (!GET_AFFINE(g, R, x, y, ctx)) { ERR_print_errors_fp(stderr); return 3; }
    char *xh = BN_bn2hex(x);
    printf("{\"trace_id\":%zu,\"ns\":%llu,\"x\":\"%s\"}\n", idx, (unsigned long long)best, xh);
    OPENSSL_free(xh);
    BN_free(k);
    idx++;
  }
  fclose(f);
  BN_free(x); BN_free(y);
  EC_POINT_free(R);
  EC_GROUP_free(g);
  BN_CTX_free(ctx);
  return 0;
}
