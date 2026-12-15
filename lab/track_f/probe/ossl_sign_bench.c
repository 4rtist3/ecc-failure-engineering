/* Track F: time ECDSA signing (EVP_DigestSign, P-521) against whichever libcrypto this is linked to.
 * Usage: ossl_sign_bench <iters> [<warmup>]
 * Emits ONE JSON line: {"openssl":"...","counter":"...","counter_hz":N,"ticks":[...]} (raw per-sign ticks).
 * Counter: aarch64 -> cntvct_el0 (ARM generic timer, typically 25-1000 MHz, NOT a cycle counter);
 *          other  -> clock_gettime(CLOCK_MONOTONIC) (ns). This program never reads rdtsc. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/crypto.h>
#include <openssl/err.h>

#if defined(__aarch64__)
static uint64_t now(void) { uint64_t v; __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(v)); return v; }
static uint64_t hz(void) { uint64_t f; __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(f)); return f; }
static const char *CNAME = "arm_cntvct_el0";
#else
static uint64_t now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000000ull + t.tv_nsec; }
static uint64_t hz(void) { return 1000000000ull; }
static const char *CNAME = "clock_gettime_monotonic";
#endif

int main(int argc, char **argv) {
  long iters = argc > 1 ? atol(argv[1]) : 2000, warm = argc > 2 ? atol(argv[2]) : 200;
  EVP_PKEY *pk = EVP_EC_gen("P-521");
  if (!pk) { ERR_print_errors_fp(stderr); return 2; }
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  unsigned char msg[32] = "track-f ecdsa timing message....", sig[128];
  uint64_t *tk = malloc(sizeof(uint64_t) * iters);
  for (long i = -warm; i < iters; i++) {
    size_t sl = sizeof sig;
    msg[0] = (unsigned char)i;
    uint64_t t0 = now();
    int ok = EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, pk) == 1 && EVP_DigestSign(ctx, sig, &sl, msg, sizeof msg) == 1;
    uint64_t t1 = now();
    if (!ok) { ERR_print_errors_fp(stderr); return 3; }
    if (i >= 0) tk[i] = t1 - t0;
  }
  printf("{\"openssl\":\"%s\",\"counter\":\"%s\",\"counter_hz\":%llu,\"ticks\":[", OpenSSL_version(OPENSSL_VERSION), CNAME, (unsigned long long)hz());
  for (long i = 0; i < iters; i++) printf("%s%llu", i ? "," : "", (unsigned long long)tk[i]);
  printf("]}\n");
  return 0;
}
