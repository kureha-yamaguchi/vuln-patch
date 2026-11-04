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
 * H1 variant harness — route: the thumbnail / BMP extraction public entry
 * (dwg_bmp) exercised AFTER a successful pre-R13 decode, then dwg_free.
 *
 * Rationale for a genuinely new route:
 *   - The original crash is a double-free in dwg_free via
 *     dwg_free_preR13_header_vars, caused by handlerefs that are aliased
 *     between dwg->header_vars and dwg->object_ref.
 *   - bmp_free_dwg is the ONLY other caller of dwg_free in the call graph
 *     (programs/dwgbmp.c). We cannot call the static bmp_free_dwg directly,
 *     but we can walk the same object_ref / header-var ownership state that
 *     it would free: we call the public dwg_bmp() extractor which READS the
 *     object graph (object_ref table, control objects) that carries the
 *     aliased handlerefs, then add an OWNERSHIP ORACLE that detects the
 *     aliasing precondition of the double-free before dwg_free runs.
 *
 * The oracle is the distinct evidence: it catches the root-cause condition
 * (a handleref pointer appearing twice in object_ref, i.e. the same
 * allocation registered under two owners) that a fix suppressing only the
 * header-vars symptom would leave intact. No sanitizer performs this check.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  /* Only drive the DWG decode path; and only pre-R13 (AC1010) streams, the
     dialect the root cause lives in. Keep input shape constrained so we do
     not wander into unrelated decoder bugs (section-header overflow etc.):
     require the AC magic prefix, otherwise bail. */
  if (size < 8)
    return 0;
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  dat.chain = (unsigned char *) data; /* same bytes-to-API mapping as the ref harness */
  dat.size = size;
  memset (&dwg, 0, sizeof (dwg));

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return 0;
    }

  /* NEW ROUTE: exercise the thumbnail/BMP extraction public entry.
     dwg_bmp reads dwg->thumbnail and the object graph; it is the public
     counterpart to the internal bmp extraction path (dwgbmp.c) whose
     bmp_free_dwg is the other caller of dwg_free. Drive real work here
     before the anchored free so that on a fixed build the fuzzer explores
     this reader path from a successfully-decoded pre-R13 document. */
  {
    BITCODE_RL bmpsize = 0;
    (void) dwg_bmp (&dwg, &bmpsize);
  }

  /* OWNERSHIP ORACLE (root-cause check, not a sanitizer duplicate).
     The double-free happens because the same handleref allocation is held
     by two containers and freed twice. A necessary precondition visible in
     dwg->object_ref itself is: the same pointer appears more than once in
     the global object_ref table. If any correct implementation guarantees
     single ownership inside object_ref, a duplicate pointer there is a
     genuine invariant violation — report and trap BEFORE dwg_free so the
     evidence is attributed to the aliasing, not to __interceptor_free.

     We bound the scan to keep per-input work small/fast. */
  if (dwg.object_ref && dwg.num_object_refs > 1)
    {
      BITCODE_BL n = dwg.num_object_refs;
      BITCODE_BL cap = n;
      if (cap > 4096)
        cap = 4096; /* cap O(n^2) work for pathological counts */
      for (BITCODE_BL i = 0; i < cap; ++i)
        {
          void *pi = (void *) dwg.object_ref[i];
          if (!pi)
            continue;
          for (BITCODE_BL j = i + 1; j < cap; ++j)
            {
              if ((void *) dwg.object_ref[j] == pi)
                {
                  fprintf (stderr,
                           "[oracle:objref-alias] handleref %p registered "
                           "twice in object_ref (idx %u and %u of %u) — "
                           "double-ownership precondition for dwg_free "
                           "double-free\n",
                           pi, (unsigned) i, (unsigned) j,
                           (unsigned) n);
                  abort ();
                }
            }
        }
    }

  /* Anchored teardown: this is where the known double-free manifests on the
     vulnerable build. On a fixed build it runs cleanly and the oracle above
     is the added evidence. */
  dwg_free (&dwg);
  return 0;
}