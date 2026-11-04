#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/*
 * H2: dwg_free_preR13_header_vars reached from an R2.x/R10/R11 version
 * string OTHER than the PoC's AC1010.
 *
 * Root cause: the pre-R13 header-variable free assumes it owns the handle-ref
 * objects in dwg->header_vars, but those refs are also registered in
 * dwg->object_ref[] (created by dwg_add_handleref/dwg_new_ref while
 * decode_preR13 runs). dwg_free then releases the same pointer twice: once
 * via the header var, once in the object_ref[] loop.
 *
 * This harness builds the container in-harness with a DIFFERENT pre-R13
 * version string (AC1009 / AC1006 / AC1004 / AC2.10...), carved from the
 * fuzz bytes, so the fuzzer starts inside a different pre-R13 dialect which
 * takes different version-guarded branches in header_variables_r11.spec.
 *
 * It also opens a NEW ROUTE: after decode+free of the fuzzed container, it
 * re-drives the SAME bytes through dwg_decode a second time on a fresh
 * Dwg_Data and frees that too (re-entrant / repeated decode-free of the
 * pre-R13 header vars), a call sequence no accepted harness makes.
 */

/* candidate pre-R13 version magics (6 bytes each, as on-disk) */
static const char *const preR13_magics[] = {
  "AC1009", /* R11/R12 */
  "AC1006", /* R10 */
  "AC1004", /* R9 */
  "AC1003", /* R2.60 */
  "AC1002", /* R2.50 */
  "AC1001", /* R2.22 */
  "AC2.10", /* R2.10 */
  "AC2.21", /* R2.21 */
  "AC010\0" /* truncated/odd */
};
#define NUM_MAGICS (sizeof (preR13_magics) / sizeof (preR13_magics[0]))

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 7)
    return 0;

  /* carve: first byte selects which pre-R13 version string to splice in,
     giving libFuzzer the whole range of pre-R13 dialects for H2. */
  unsigned sel = data[0] % NUM_MAGICS;
  const char *magic = preR13_magics[sel];

  /* payload is the rest of the fuzz bytes, spliced after the 6-byte magic.
     Keep the PoC's bytes-to-API mapping: the parsed bytes follow the magic
     exactly as in a real pre-R13 container (fixed header: entity/section
     offsets, table descriptors, header var bytes), all owned by the fuzzer. */
  const uint8_t *payload = data + 1;
  size_t paylen = size - 1;

  size_t buflen = 6 + paylen;
  unsigned char *buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, magic, 6);
  memcpy (buf + 6, payload, paylen);
  buf[buflen] = '\0';

  /* --- Route 1: decode the fuzzed pre-R13 container, then free it. --- */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = buflen;
    dat.byte = 0;
    dat.bit = 0;

    int err = dwg_decode (&dat, &dwg);
    (void)err;
    /* mirror reference harness: free regardless of error — the partially
       built dwg still carries header_vars refs aliased in object_ref[]. */
    dwg_free (&dwg);
  }

  /* --- Route 2 (new): re-decode the SAME bytes into a FRESH Dwg_Data and
     free again. This exercises repeated pre-R13 decode/free with the same
     container through a call sequence no accepted harness makes, letting the
     fixed build explore from here rather than re-finding the known crash. --- */
  {
    Dwg_Data dwg2;
    Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
    memset (&dwg2, 0, sizeof (dwg2));
    dat2.chain = buf;
    dat2.size = buflen;
    dat2.byte = 0;
    dat2.bit = 0;

    int err2 = dwg_decode (&dat2, &dwg2);
    (void)err2;
    dwg_free (&dwg2);
  }

  free (buf);
  return 0;
}