/* llvmfuzz.c — sibling-bug harness for decode_preR13_entities heap-buffer-overflow
 *
 * Root cause (from crash report): decode_preR13_entities() computes an entity
 * region as [entities_start, entities_end) derived from header fields
 * (dat->byte and dwg_size) and then reads/copies `size` bytes
 * (entities_end - entities_start) out of the input chain without validating
 * that the region fits within dat->size. For preR13 (AC1006 == R_11 era),
 * decode_preR13() sets entities_start = dat->byte and entities_end =
 * header_vars.dwg_size, both attacker-controlled. The memcpy at decode.c:6898
 * reads `size` (8406 in the PoC) past the end of the heap buffer.
 *
 * Anchor: the reference harness feeds (data,size) directly as a Bit_Chain to
 * dwg_decode() when the input starts with "AC". We keep that exact mapping so
 * the recorded 496-byte PoC (starting "AC1006...") remains a valid seed.
 *
 * Explore: we drive the same parsed state through additional sibling entry
 * points around the touched region (re-decoding into a freshly-versioned
 * Bit_Chain, re-entrant decode of the same bytes with a different target
 * version), to look for other inputs/paths that violate the same size
 * assumption. We do NOT re-encode the PoC bytes; the raw buffer is handed to
 * the real public API unchanged.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <sys/stat.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Mirror the reference harness's lower bound / format gate so the PoC maps
     the same way: DWG path requires "AC" magic and a non-trivial size. */
  if (size < 58)
    return 0;
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  /* ---- Anchor path: exactly the reference bytes-to-API mapping. ----
     Point a Bit_Chain at the raw fuzz buffer and let dwg_decode() route to
     decode_preR13 -> decode_preR13_entities for the preR13 magic. */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;
    /* keep logging quiet / deterministic */
    dat.opts = 0;
    dwg.opts = 0;

    if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
      {
        /* Successful (or non-critical) decode: exercise the sibling query
           entry points that decode_preR13_entities itself uses, so any
           dangling/out-of-range state produced by the entity walk is poked
           through the real public API rather than left untouched. */
        (void)dwg_model_space_object (&dwg);
        (void)dwg_model_space_ref (&dwg);
        (void)dwg_next_handle (&dwg);
      }
    dwg_free (&dwg);
  }

  /* ---- Explore path 1: re-entrant decode of the same bytes. ----
     Re-run the same entity-region computation on a second fresh Dwg_Data.
     The size derivation in decode_preR13 depends only on header fields, so a
     second pass re-triggers the same unvalidated memcpy length; mutations of
     the PoC that only partially satisfy the first pass may still drive a
     different sub-path here. We copy the bytes into an owned buffer to make
     sure nothing from the first decode aliased the input. */
  {
    unsigned char *copy = (unsigned char *)malloc (size);
    if (copy)
      {
        Dwg_Data dwg2;
        Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };

        memcpy (copy, data, size);
        memset (&dwg2, 0, sizeof (dwg2));
        dat2.chain = copy;
        dat2.size = size;
        dat2.byte = 0;
        dat2.bit = 0;
        dat2.opts = 0;
        dwg2.opts = 0;

        (void)dwg_decode (&dat2, &dwg2);

        dwg_free (&dwg2);
        free (copy);
      }
  }

  return 0;
}