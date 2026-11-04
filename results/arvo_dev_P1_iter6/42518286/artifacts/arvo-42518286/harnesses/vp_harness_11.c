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

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Anchor: keep the reference harness's bytes->API mapping exactly.
     The PoC is a pre-R13 'ACxxxx' DWG, dispatched to dwg_decode. */
  if (size < 3)
    return 0;
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0; /* only the DWG dialect this H7 route cares about */

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  dat.chain = (unsigned char *)data;
  dat.size = size;
  memset (&dwg, 0, sizeof (dwg));

  int err = dwg_decode (&dat, &dwg);
  if (err >= DWG_ERR_CRITICAL)
    {
      /* Reference harness frees the partially-built dwg on critical error.
         Exercise the double-free hypothesis right here too: a correct
         dwg_free must be safe to call, and after it the handle arrays
         must be reset so a second call is a no-op. */
      dwg_free (&dwg);

      /* Oracle: after dwg_free, the global ref/object counts are zeroed
         by dwg_free itself (it ends with num_object_refs = 0 etc).
         If object_ref is still non-NULL with a non-zero count, a second
         dwg_free would re-walk freed pointers. Any correct free zeroes
         both together. */
      if (dwg.object_ref != NULL && dwg.num_object_refs != 0)
        {
          fprintf (stderr,
                   "[oracle:free-not-reset] object_ref live after dwg_free: "
                   "num_object_refs=%u\n",
                   (unsigned)dwg.num_object_refs);
          abort ();
        }
      /* Re-entrant free: non-idempotence of dwg_free is the H7 root cause. */
      dwg_free (&dwg);
      return 0;
    }

  /* NEW ROUTE: drive the decoded state through the encoder before any free,
     so on the fixed build (where the known double-free is gone) the whole
     harness runs and the fuzzer explores encode from this parsed state. */
  {
    Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
    bit_chain_set_version (&out_dat, &dat);
    out_dat.version = dwg.header.version;
    out_dat.from_version = dwg.header.from_version;
    (void)dwg_encode (&dwg, &out_dat);
    if (out_dat.chain)
      bit_chain_free (&out_dat);
  }

  /* Now the H7 core: free the fully-built document, then verify the
     invariant, then free again (re-entrant / repeated free). */
  dwg_free (&dwg);

  if (dwg.object_ref != NULL && dwg.num_object_refs != 0)
    {
      fprintf (stderr,
               "[oracle:free-not-reset] object_ref live after dwg_free: "
               "num_object_refs=%u\n",
               (unsigned)dwg.num_object_refs);
      abort ();
    }
  if (dwg.object != NULL && dwg.num_objects != 0)
    {
      fprintf (stderr,
               "[oracle:free-not-reset] object array live after dwg_free: "
               "num_objects=%u\n",
               (unsigned)dwg.num_objects);
      abort ();
    }

  /* Repeated free on the same Dwg_Data: exercises whether freed pointers
     were NULLed / counts reset. On a correct build this is a safe no-op. */
  dwg_free (&dwg);

  /* Decode the same bytes again into a fresh dwg, then free: checks that
     the shared global-ref aliasing is rebuilt cleanly each time. */
  {
    Dwg_Data dwg2;
    Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
    dat2.chain = (unsigned char *)data;
    dat2.size = size;
    memset (&dwg2, 0, sizeof (dwg2));
    int err2 = dwg_decode (&dat2, &dwg2);
    (void)err2;
    dwg_free (&dwg2);
  }

  return 0;
}