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
 * H8 harness: route into the R2007 (AC1021) decode path so that
 * obj_string_stream and the surrounding read_2007_section_* copy helpers
 * see file-controlled sizes, the same "length-from-file used to position or
 * copy within chain" root cause as the pre-R13 memcpy overflow.
 *
 * Anchor: the recorded PoC is an AC1006 (pre-R13) file. We keep the exact
 * reference byte->API mapping (pass (data,size) straight into dwg_decode via
 * dat.chain/dat.size) so the seed PoC still reaches decode_preR13 ->
 * decode_preR13_entities exactly as the reference harness does.
 *
 * Explore: BEFORE the anchoring decode, when the fuzzer mutates the magic
 * to "AC1021" we take a DIFFERENT public route (dwg_decode -> decode_R2007 ->
 * read_2007_section_objects -> dwg_decode_add_object -> obj_string_stream),
 * a region entry point no accepted harness drives, and we additionally call
 * dwg_resolve_objectrefs_silent, read_r2007_init and dwg_version_type which
 * are in the "not yet exercised" list.
 *
 * To steer AWAY from the unrelated R13-R2000 bit_read_B over-read, we never
 * synthesise or allow the AC1012..AC1018 magics to reach the generic decode:
 * for the R2007 exploration we overwrite the magic to AC1021 in our own copy
 * and only drive that copy through dwg_decode when it is genuinely AC1021.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 58)
    return 0;

  /* ---- Exploration route: R2007 (AC1021) ------------------------------- */
  /* Build a container that forces the R2007 branch of dwg_decode, splicing
   * the fuzz bytes into the body so the fuzzer owns the R2007 header,
   * pages map, object bitsize and string-stream size words that drive
   * obj_string_stream / read_2007_section_* copies. */
  {
    size_t n = size;
    unsigned char *buf = (unsigned char *)malloc (n + 1);
    if (buf)
      {
        memcpy (buf, data, n);
        buf[n] = '\0';

        /* Force AC1021 magic regardless of the fuzzed prefix so we always
         * enter decode_R2007 and never the R13-R2000 stage (which owns the
         * unrelated bit_read_B over-read). The remaining bytes - including
         * the R2007 header at 0x80, the pages map, per-object bitsize and
         * the string-stream size words - are fuzzer-controlled. */
        buf[0] = 'A';
        buf[1] = 'C';
        buf[2] = '1';
        buf[3] = '0';
        buf[4] = '2';
        buf[5] = '1';

        {
          Dwg_Data dwg;
          Bit_Chain dat = { NULL, 0, 0, 0, 0 };
          memset (&dwg, 0, sizeof (dwg));
          dat.chain = buf;
          dat.size = n;
          dat.byte = 0;
          dat.bit = 0;

          /* exercise a not-yet-covered helper on the version we selected */
          (void)dwg_version_type (dwg_version_hdr_type ("AC1021"));

          /* read_r2007_init is on the uncovered list and SINCE(R_2010)
           * path uses it; calling it here is harmless and keeps the
           * R2007 reader state sane for some sub-versions. */
          read_r2007_init (&dwg);

          if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
            {
              /* drive the decoded (possibly partially decoded) object graph
               * through reference resolution - another uncovered region
               * function - so string-stream-produced refs get walked. */
              dwg_resolve_objectrefs_silent (&dwg);
            }
          dwg_free (&dwg);
        }
        free (buf);
      }
  }

  /* ---- Anchor route: feed the PoC bytes to the API exactly as the --------
   * reference harness does, so the seeded PoC still reproduces its own
   * path (pre-R13 decode_preR13_entities) and the fuzzer stays anchored. */
  if (data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;

      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          return 0;
        }
      dwg_free (&dwg);
    }

  return 0;
}