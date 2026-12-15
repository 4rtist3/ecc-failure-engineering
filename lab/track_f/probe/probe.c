/* Track F native timing probe — portable clock:
 *   Linux (the host the assignment asks for): clock_gettime(CLOCK_MONOTONIC), unit = ns
 *   macOS (Apple Silicon): mach_absolute_time, ticks converted to ns by the timebase.
 * Usage: probe <vuln|ct> <scale> <trials> <bits>      (collect timing traces)
 *        probe timer                                 (self-calibration, one JSON line)
 * For each character of <bits> (a '0'/'1' string), time the target operation <trials> times and
 * emit one JSONL line {"trace_id","bit","ns"} with the MIN estimate (least scheduler noise).
 * The timed region contains ONLY the target op; output is buffered and printed after all timing. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#ifdef __APPLE__
#include <mach/mach_time.h>
#endif

#ifdef __APPLE__
static mach_timebase_info_data_t g_tb;
static void timer_init(void) { mach_timebase_info(&g_tb); }
static uint64_t now_ticks(void) { return mach_absolute_time(); }
static uint64_t ticks_to_ns(uint64_t t) { return t * (uint64_t)g_tb.numer / (uint64_t)g_tb.denom; }
#else
static void timer_init(void) {}
static uint64_t now_ticks(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
static uint64_t ticks_to_ns(uint64_t t) { return t; } /* already ns */
#endif

/* Smallest increment THIS clock shows to C code in this binary. Measured here (not in Python) so
 * the number describes the clock the traces were taken with, without interpreter overhead. */
static double self_resolution_ns(void) {
  enum { MAXI = 256 };
  uint64_t incs[MAXI];
  int n = 0;
  uint64_t prev = now_ticks();
  for (long i = 0; i < 8000000 && n < MAXI; i++) {
    uint64_t cur = now_ticks();
    if (cur > prev) { incs[n++] = cur - prev; prev = cur; }
  }
  if (n == 0) return 1.0;
  for (int i = 1; i < n; i++) { /* insertion sort */
    uint64_t key = incs[i];
    int j = i - 1;
    while (j >= 0 && incs[j] > key) { incs[j + 1] = incs[j]; j--; }
    incs[j + 1] = key;
  }
  double m = (double)ticks_to_ns(incs[n / 2]);
  if (n % 2 == 0) m = (m + (double)ticks_to_ns(incs[n / 2 - 1])) / 2.0;
  return m;
}

static const char *timer_name(void) {
#ifdef __APPLE__
  return "mach_absolute_time";
#else
  return "clock_gettime(CLOCK_MONOTONIC)";
#endif
}

/* vulnerable: work depends on the secret bit (data-dependent branch -> timing leak). */
static uint64_t target_vuln(int bit, uint32_t scale) {
  volatile uint64_t acc = 0;
  uint32_t n = bit ? scale * 2u : scale;
  for (uint32_t i = 0; i < n; i++) acc += i * 2654435761u;
  return acc;
}
/* constant-time: same work regardless of the bit. */
static uint64_t target_ct(int bit, uint32_t scale) {
  volatile uint64_t acc = 0;
  uint32_t n = scale * 2u;
  (void)bit;
  for (uint32_t i = 0; i < n; i++) acc += i * 2654435761u;
  return acc;
}

int main(int argc, char **argv) {
  timer_init();
  if (argc == 2 && strcmp(argv[1], "timer") == 0) {
#ifdef __APPLE__
    double res = (double)g_tb.numer / (double)g_tb.denom;
    const char *method = "timebase";
#else
    double res = self_resolution_ns();
    const char *method = "measured in C: median of smallest observed increments";
#endif
    printf("{\"timer\":\"%s\",\"resolution_ns\":%.2f,\"resolution_method\":\"%s\"}\n",
           timer_name(), res, method);
    return 0;
  }
  if (argc != 5) { fprintf(stderr, "usage: probe <vuln|ct> <scale> <trials> <bits>\n"); return 2; }
  timer_init();
  int ct = strcmp(argv[1], "ct") == 0;
  uint32_t scale = (uint32_t)strtoul(argv[2], NULL, 10);
  int trials = atoi(argv[3]);
  const char *bits = argv[4];
  size_t nbits = strlen(bits);

  /* buffer results, print after timing so IO is outside the measured region */
  uint64_t *out = malloc(nbits * sizeof(uint64_t));
  for (size_t b = 0; b < nbits; b++) {
    int bit = bits[b] - '0';
    uint64_t best = ~0ull;
    for (int t = 0; t < trials; t++) {
      uint64_t a = now_ticks();
      if (ct) target_ct(bit, scale); else target_vuln(bit, scale);
      uint64_t d = now_ticks() - a;
      if (d < best) best = d;
    }
    out[b] = ticks_to_ns(best); /* ns */
  }
  for (size_t b = 0; b < nbits; b++)
    printf("{\"trace_id\":%zu,\"bit\":%d,\"ns\":%llu}\n", b, bits[b] - '0', (unsigned long long)out[b]);
  free(out);
  return 0;
}
