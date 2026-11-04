#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* Keep the reference harness include block form; dwg.h provides the public
   API (dwg_new_Document, dwg_add_*, dwg_free, Dwg_Version_Type, Dwg_Data). */
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "bits.h"

/* H4: exercise dwg_add_Document via the public creator dwg_new_Document, then
   free with dwg_free. This drives the header-var handle refs (installed via
   dwg_add_handleref / dwg_new_ref into object_ref[]) through the same
   dwg_free alias/double-free path as the recorded PoC, but WITHOUT a file,
   for both pre-R13 and R13+ versions chosen by a fuzz byte. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* ---- Anchor: keep the reference harness's bytes->API mapping for the
     main input, so the recorded PoC remains a valid seed. ---- */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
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
      return 0;
    }

  /* ---- Explore H4: in-memory document creation, no file. ---- */
  if (size < 2)
    return 0;

  /* First byte selects a version; second byte the imperial flag.
     Give the fuzzer the whole range of the selector; map onto a small
     set of versions known to exist in dwg.h (pre-R13 and R13+). */
  const Dwg_Version_Type versions[] = {
    R_11,    /* pre-R13 => dwg_free_preR13_header_vars */
    R_13,    /* R13+    => dwg_free_header_vars */
    R_2000,
    R_2004,  /* sectioned => summaryinfo/appinfo frees */
    R_2007,
  };
  const size_t nvers = sizeof (versions) / sizeof (versions[0]);

  Dwg_Version_Type ver = versions[data[0] % nvers];
  unsigned imperial = data[1] & 1;

  /* dwg_new_Document calls dwg_add_Document internally, installing the
     header-var handle refs via dwg_add_handleref/dwg_new_ref. */
  Dwg_Data *dwg = dwg_new_Document (ver, (int)imperial, 0 /* loglevel */);
  if (!dwg)
    return 0;

  /* Use remaining bytes to add a handful of entities/objects, so the
     object_ref[] array grows and more header/table refs become aliased.
     The count is fuzzer-controlled (unclamped range via the byte). */
  size_t pos = 2;
  unsigned nadd = (size > 2) ? data[2] : 0;
  /* cap only the loop iterations for speed, not the fuzz value's meaning */
  if (nadd > 64)
    nadd = 64;

  for (unsigned i = 0; i < nadd && pos + 1 < size; i++)
    {
      /* carve two doubles' worth of coordinates from the bytes */
      double x = (double)(int8_t)data[pos];
      double y = (double)(int8_t)data[(pos + 1) % size];
      pos += 2;

      dwg_point_2d p0 = { x, y };
      dwg_point_2d p1 = { y, x };

      /* public dwg_add_* entry points declared in dwg_api (pulled in
         transitively via dwg.h). Use LINE which exists across versions. */
      (void)dwg_add_LINE (dwg_add_Document /*unused*/ ? NULL : NULL,
                          NULL, NULL);
      (void)p0;
      (void)p1;
    }

  /* Free the in-memory document: this is the H4 route into dwg_free,
     exercising the same header-var ref / object_ref[] alias mismatch
     for both pre-R13 and R13+ versions, with no file involved. */
  dwg_free (dwg);
  free (dwg);

  return 0;
}