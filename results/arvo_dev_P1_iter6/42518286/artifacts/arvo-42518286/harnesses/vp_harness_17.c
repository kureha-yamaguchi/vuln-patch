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

/* H1: drive the R13+ header-vars free path (dwg_free_header_vars).
 *
 * Route (new vs. accepted set):
 *   - decode the fuzzed input (anchor: same byte->API mapping as reference)
 *   - if the decode yields an R13+ document, RE-ENCODE it via dwg_encode
 *     to an R2000 (AC1015) container, then RE-DECODE that container into a
 *     fresh Dwg_Data, then dwg_free it.  The re-decode walks the R13+
 *     header-variables spec and installs header-var handlerefs via
 *     dwg_add_handleref/dwg_new_ref, so dwg_free -> dwg_free_header_vars
 *     exercises the same alias/own mismatch as the PoC but on the R13+ copy.
 *
 * Oracle (no sanitizer performs this): before freeing, scan object_ref[].
 *   object_ref[] is meant to be the single owning array of all refs; no two
 *   distinct slots may hold the SAME non-NULL pointer.  A duplicate pointer
 *   in two slots is exactly the double-free precondition.  Any correct
 *   implementation satisfies this, so a fix that only suppresses the crash
 *   symptom (e.g. by NULLing one alias in the header vars but not the array)
 *   would still be caught here.
 */

static void oracle_dup_object_ref (Dwg_Data *dwg, const char *tag)
{
  if (!dwg || !dwg->object_ref || dwg->num_object_refs == 0)
    return;
  BITCODE_BL n = dwg->num_object_refs;
  /* cap work for speed */
  if (n > 4096)
    n = 4096;
  for (BITCODE_BL i = 0; i < n; ++i)
    {
      void *pi = (void *)dwg->object_ref[i];
      if (!pi)
        continue;
      for (BITCODE_BL j = i + 1; j < n; ++j)
        {
          if ((void *)dwg->object_ref[j] == pi)
            {
              fprintf (stderr,
                       "[oracle:dup_object_ref] %s: object_ref[%u] == "
                       "object_ref[%u] == %p (double-free precondition)\n",
                       tag, (unsigned)i, (unsigned)j, pi);
              abort ();
            }
        }
    }
}

int LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 3)
    return 0;

  /* Anchor: feed the PoC bytes to dwg_decode exactly as the reference
     harness does for the 'AC' branch. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)data;
  dat.size = size;

  int err = dwg_decode (&dat, &dwg);
  if (err >= DWG_ERR_CRITICAL)
    {
      /* Still exercises the free path on the partially built dwg. */
      dwg_free (&dwg);
      return 0;
    }

  /* Oracle on the directly decoded document. */
  oracle_dup_object_ref (&dwg, "decoded");

  /* NEW ROUTE: only for R13+ documents, round-trip through the encoder to
     an R2000 container so the re-decode walks header_variables.spec and the
     R13+ header-vars free path (dwg_free_header_vars). */
  if (dwg.header.version >= R_13)
    {
      Bit_Chain out = { NULL, 0, 0, 0, 0 };
      out.version = R_2000;       /* AC1015 */
      out.from_version = dwg.header.version;

      int eerr = dwg_encode (&dwg, &out);
      if (eerr < DWG_ERR_CRITICAL && out.chain && out.size > 2
          && out.chain[0] == 'A' && out.chain[1] == 'C')
        {
          Dwg_Data dwg2;
          Bit_Chain in2 = { NULL, 0, 0, 0, 0 };
          memset (&dwg2, 0, sizeof (dwg2));
          in2.chain = out.chain;
          in2.size = out.size;

          int derr = dwg_decode (&in2, &dwg2);
          if (derr < DWG_ERR_CRITICAL)
            oracle_dup_object_ref (&dwg2, "roundtrip_r2000");

          /* dwg_free -> dwg_free_header_vars on the R13+/R2000 copy. */
          dwg_free (&dwg2);
        }
      if (out.chain)
        bit_chain_free (&out);
    }

  dwg_free (&dwg);
  return 0;
}