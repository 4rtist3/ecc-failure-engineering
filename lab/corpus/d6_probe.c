/* D6 collector — native stand-in for a scalar multiplication (Topic 14, Revised spec D6).
 *
 * Not a real curve operation and not a CVE measurement: the workload is a chain of multiply-adds
 * whose length depends on a secret bit ("vuln") or is fixed ("ct"). What IS real is the measurement:
 * wall time by clock_gettime(CLOCK_MONOTONIC) and a hardware counter — RDTSC on x86, the ARM
 * virtual counter CNTVCT_EL0 on aarch64 (a fixed-frequency counter, not core cycles).
 *
 * usage: d6_probe <vuln|ct> <trials> [scale]
 * output: one JSON object per trial, the two bit classes measured back to back (interleaved):
 *   {"trial":0,"ns":[<bit0>,<bit1>],"cyc":[<bit0>,<bit1>]}
 * The last line carries a checksum so the compiler cannot drop the work. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__x86_64__) || defined(__i386__)
#define CYCLES_COUNTER "rdtsc"
static uint64_t cycles_now(void) {
  unsigned lo, hi;
  __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
  return ((uint64_t)hi << 32) | lo;
}
#elif defined(__aarch64__)
#define CYCLES_COUNTER "cntvct_el0"
static uint64_t cycles_now(void) {
  uint64_t v;
  __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v));
  return v;
}
#else
#define CYCLES_COUNTER "none"
static uint64_t cycles_now(void) { return 0; }
#endif

static uint64_t ns_now(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static volatile uint64_t g_sink;

/* FNV-style multiply-add: no table, no early exit, every step depends on the previous one. */
static uint64_t work(unsigned secret_bit, int constant_time, uint32_t scale) {
  uint64_t acc = 0x9E3779B97F4A7C15ull;
  uint32_t n = constant_time ? scale : (secret_bit ? scale : 1u);
  for (uint32_t i = 0; i < n; i++) acc = acc * 0x100000001B3ull + (uint64_t)i;
  return acc;
}

int main(int argc, char **argv) {
  if (argc < 3 || argc > 4) {
    fprintf(stderr, "usage: d6_probe <vuln|ct> <trials> [scale]\n");
    return 2;
  }
  if (strcmp(argv[1], "vuln") != 0 && strcmp(argv[1], "ct") != 0) {
    fprintf(stderr, "target must be vuln or ct\n");
    return 2;
  }
  int ct = strcmp(argv[1], "ct") == 0;
  long trials = atol(argv[2]);
  uint32_t scale = argc == 4 ? (uint32_t)strtoul(argv[3], NULL, 10) : 20000u;
  if (trials <= 0 || scale == 0) {
    fprintf(stderr, "trials and scale must be positive\n");
    return 2;
  }
  uint64_t sum = 0;
  for (long t = 0; t < trials; t++) {
    uint64_t ns[2], cyc[2];
    for (int b = 0; b < 2; b++) {
      uint64_t c0 = cycles_now(), n0 = ns_now();
      uint64_t acc = work((unsigned)b, ct, scale);
      uint64_t n1 = ns_now(), c1 = cycles_now();
      ns[b] = n1 - n0;
      cyc[b] = c1 - c0;
      sum += acc;
    }
    printf("{\"trial\":%ld,\"ns\":[%llu,%llu],\"cyc\":[%llu,%llu]}\n", t,
           (unsigned long long)ns[0], (unsigned long long)ns[1],
           (unsigned long long)cyc[0], (unsigned long long)cyc[1]);
  }
  g_sink = sum;
  printf("{\"checksum\":\"%016llx\",\"cycles_counter\":\"%s\"}\n", (unsigned long long)sum, CYCLES_COUNTER);
  return 0;
}
