/* Track F native timing probe (Apple Silicon, mach_absolute_time).
 * Usage: probe <vuln|ct> <scale> <trials> <bits>
 * For each character of <bits> (a '0'/'1' string), time the target operation <trials> times and
 * emit one JSONL line {"trace_id","bit","ns"} with the MIN estimate (least scheduler noise).
 * The timed region contains ONLY the target op; output is buffered and printed after all timing. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <mach/mach_time.h>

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
  if (argc != 5) { fprintf(stderr, "usage: probe <vuln|ct> <scale> <trials> <bits>\n"); return 2; }
  int ct = strcmp(argv[1], "ct") == 0;
  uint32_t scale = (uint32_t)strtoul(argv[2], NULL, 10);
  int trials = atoi(argv[3]);
  const char *bits = argv[4];
  size_t nbits = strlen(bits);

  mach_timebase_info_data_t tb; mach_timebase_info(&tb);
  /* buffer results, print after timing so IO is outside the measured region */
  uint64_t *out = malloc(nbits * sizeof(uint64_t));
  for (size_t b = 0; b < nbits; b++) {
    int bit = bits[b] - '0';
    uint64_t best = ~0ull;
    for (int t = 0; t < trials; t++) {
      uint64_t a = mach_absolute_time();
      if (ct) target_ct(bit, scale); else target_vuln(bit, scale);
      uint64_t d = mach_absolute_time() - a;
      if (d < best) best = d;
    }
    out[b] = best * tb.numer / tb.denom; /* ns */
  }
  for (size_t b = 0; b < nbits; b++)
    printf("{\"trace_id\":%zu,\"bit\":%d,\"ns\":%llu}\n", b, bits[b] - '0', (unsigned long long)out[b]);
  free(out);
  return 0;
}
