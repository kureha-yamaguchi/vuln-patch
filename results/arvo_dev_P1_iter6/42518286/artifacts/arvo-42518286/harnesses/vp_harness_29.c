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

/* Map a fuzz byte to a Dwg_Version_Type. Deliberately span pre-R13 and R13+
 * so dwg_free takes both dwg_free_preR13_header_vars and dwg_free_header_vars,
 * exercising the same alias/free mismatch for in-memory documents. */
static Dwg_Version_Type
pick_version (uint8_t b)
{
  switch (b % 10)
    {
    case 0: return R_11;
    case 1: return R_12;
    case 2: return R_13;
    case 3: return R_14;
    case 4: return R_2000;
    case 5: return R_2004;
    case 6: return R_2007;
    case 7: return R_2010;
    case 8: return R_2013;
    default: return R_2018;
    }
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* --- Route A (NEW): in-memory document creation per H4. ----------------
   * dwg_add_Document installs header-var refs via dwg_add_handleref/
   * dwg_new_ref (registered in object_ref[]). Freeing that document with
   * dwg_free exercises the alias/free mismatch for BOTH pre-R13 (via
   * dwg_free_preR13_header_vars) and R13+ (via dwg_free_header_vars) without
   * needing any file bytes. The fuzz byte owns the version, so the fuzzer
   * can drive dwg_free_header_vars, a path not yet exercised by the set. */
  if (size >= 1)
    {
      uint8_t vbyte = data[0];
      uint8_t imperial = (size >= 2) ? (data[1] & 1) : 0;
      Dwg_Version_Type ver = pick_version (vbyte);

      Dwg_Data *doc = dwg_new_Document (ver, (int)imperial, 0);
      if (doc)
        {
          /* Round-trip the freshly-built document through the encoder.
           * dwg_encode walks the same header-var refs and object_ref[]
           * entries; doing it before the free makes the fixed build run
           * real work along the R13+ header path before teardown. */
          Bit_Chain enc = { NULL, 0, 0, 0, 0 };
          enc.version = ver;
          enc.from_version = ver;
          (void)dwg_encode (doc, &enc);
          if (enc.chain)
            bit_chain_free (&enc);

          /* dwg_free must handle header-var refs that are aliased in
           * object_ref[] without double-freeing them. */
          dwg_free (doc);
          free (doc);
        }
    }

  /* --- Route B (ANCHOR): standard decode path on the main input. ---------
   * Keeps the reference harness's bytes-to-API mapping so the recorded PoC
   * remains a valid seed: an 'AC' magic drives dwg_decode -> decode_preR13
   * -> dwg_add_Document -> dwg_free. */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;

      if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
          dwg_free (&dwg);
          return 0;
        }
      dwg_free (&dwg);
    }

  return 0;
}