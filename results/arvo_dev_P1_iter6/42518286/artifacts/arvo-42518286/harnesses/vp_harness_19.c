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

/* Candidate pre-R13 (and R2.x-R9) version magics, all < R_13.
   AC1010 is the PoC's own dialect and deliberately NOT here: the goal is to
   drive dwg_free_preR13_header_vars along a *different* version branch of
   header_variables_r11.spec, where different version-guarded handle fields
   are freed while still aliased in object_ref[]. */
static const char *const PRE13_MAGICS[] = {
  "AC1009", /* R11/R12 */
  "AC1006", /* R10 */
  "AC1004", /* R9 */
  "AC1003", /* R2.60 */
  "AC1002", /* R2.50 */
  "AC1001", /* R2.21 */
  "AC2.10", /* R2.10 */
  "MC0.0",  /* R1.x */
};
#define NUM_MAGICS (sizeof (PRE13_MAGICS) / sizeof (PRE13_MAGICS[0]))

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  unsigned char *buf;
  size_t maglen;
  const char *magic;

  /* Need at least a selector byte plus some header bytes. */
  if (size < 8)
    return 0;

  /* Carve the dialect selector explicitly from the first fuzz byte; give the
     fuzzer the whole range of pre-R13 version strings so it starts inside the
     right (non-AC1010) branch rather than discovering it from the PoC. */
  magic = PRE13_MAGICS[data[0] % NUM_MAGICS];
  maglen = strlen (magic);

  /* Build the container in-harness: force the 6-byte version magic at the
     front, then splice the remaining fuzz bytes (the PoC's pre-R13 fixed
     header: entity start/end, section offsets, table descriptors) verbatim
     after it. The library detects pre-R13 from these leading version bytes. */
  buf = (unsigned char *) malloc (maglen + (size - 1) + 1);
  if (!buf)
    return 0;
  memcpy (buf, magic, maglen);
  /* The fuzzer owns everything after the version string: table counts,
     offsets and header-var bytes that decide whether decode_preR13 reaches
     dwg_add_Document and how many header handle vars it installs. */
  memcpy (buf + maglen, data + 1, size - 1);
  buf[maglen + (size - 1)] = '\0';

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = maglen + (size - 1);
  dat.byte = 0;
  dat.bit = 0;

  /* ANCHOR: same bytes-to-API mapping as the reference harness for the 'AC'
     branch -- hand the raw buffer straight to dwg_decode. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      /* On a decode error the reference harness still frees the
         partially-built dwg; do the same so we exercise the preR13 header-var
         free on a half-initialised header for this alternate dialect. */
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  /* NEW ROUTE: before the free that reproduces the hazard, drive the same
     decoded state through dwg_encode -- a project function the existing
     harness set does not call on this path. This walks the header vars and
     object_ref aliases for read, a distinct route into/around the region, and
     lets the fuzzer explore re-serialisation of the pre-R13 document on the
     fixed build (where the double-free is gone). */
  {
    Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
    bit_chain_set_version (&out_dat, &dat);
    /* Keep the output version pre-R13 to stay inside the targeted dialect. */
    out_dat.version = dwg.header.version;
    if (dwg_encode (&dwg, &out_dat) < DWG_ERR_CRITICAL)
      {
        /* out_dat.chain is owned by us here (allocated by the encoder). */
        if (out_dat.chain)
          bit_chain_free (&out_dat);
      }
    else if (out_dat.chain)
      {
        bit_chain_free (&out_dat);
      }
  }

  /* Now the frame we are interrogating: dwg_free -> (version < R_13) ->
     dwg_free_preR13_header_vars, reached via AC1009/AC1006/AC1004/AC2.10 etc.
     instead of AC1010. The version-guarded handle fields freed here differ
     from the PoC's, so any that are also aliased in object_ref[] double-free
     the same way the original did -- a sibling of the recorded crash. */
  dwg_free (&dwg);

  free (buf);
  return 0;
}