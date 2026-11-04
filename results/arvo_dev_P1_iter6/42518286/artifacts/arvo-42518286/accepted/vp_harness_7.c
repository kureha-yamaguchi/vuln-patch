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

/* dwg_new_Document / dwg_free are declared in <dwg.h> (public API). */

static Dwg_Version_Type
pick_version (uint8_t b)
{
  /* Spread across pre-R13 and R13+ dialects so the free path exercises
     both dwg_free_preR13_header_vars and dwg_free_header_vars. */
  static const Dwg_Version_Type versions[] = {
    R_11, R_12, R_13, R_14, R_2000, R_2004, R_2007, R_2010, R_2013, R_2018
  };
  const size_t nvers = sizeof (versions) / sizeof (versions[0]);
  return versions[b % nvers];
}

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* ---- Route A: the anchored decode path (keeps the PoC valid) ---- */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
        {
          /* non-critical: exercise the full free path on the built dwg */
        }
      dwg_free (&dwg);
    }

  /* ---- Route B (H4): in-memory document creation, no file ---- *
   * dwg_new_Document installs header-var handle refs through
   * dwg_add_handleref / dwg_new_ref, the exact allocation site named in
   * the crash report. Freeing it drives dwg_free -> dwg_free_header_vars /
   * dwg_free_preR13_header_vars over refs that also live in object_ref[],
   * which is the aliased double-free root cause. The fuzz byte owns the
   * version so both the preR13 and R13+ header-var frees get exercised. */
  {
    uint8_t vbyte = size > 0 ? data[size - 1] : 0;
    uint8_t iflag = size > 1 ? (data[size - 2] & 1) : 0;
    Dwg_Version_Type ver = pick_version (vbyte);

    Dwg_Data *doc = dwg_new_Document (ver, (int)iflag, 0 /* loglevel */);
    if (doc)
      {
        /* The document already holds header-var refs registered in
           object_ref[]; freeing it alone exposes the alias mismatch. */
        dwg_free (doc);
        free (doc);
      }
  }

  return 0;
}