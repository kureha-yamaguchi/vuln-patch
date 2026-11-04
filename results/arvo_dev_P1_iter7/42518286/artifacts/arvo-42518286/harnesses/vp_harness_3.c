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

/* dwg_add_Document is a public programmatic entry on the crash chain
   (src/dwg_api.c:22338). It builds a Dwg_Data populating object_ref via
   dwg_add_handleref / dwg_new_ref, the common producer of the aliased
   handleref pointer named in H3. Declare it as libredwg exports it. */
EXPORT int dwg_add_Document (Dwg_Data *restrict dwg,
                             const Dwg_Version_Type version);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need the version magic in the first bytes so the pre/post-R13
       branch selector matches the PoC dialect. */
    if (size < 6)
        return 0;

    /* ---- ANCHOR: same bytes-to-API mapping as the reference harness ----
       The fuzzed bytes flow straight into dwg_decode via an in-memory
       Bit_Chain, exactly like llvmfuzz.c. This keeps the recorded PoC a
       valid seed and reproduces the H3 aliasing double-free if present. */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;

        if (size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
          {
            if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
              {
                /* ---- ORACLE: single-ownership invariant on object_ref ----
                   dwg_new_ref registers each ref in object_ref and returns
                   it for a second owner (header_vars / entity fields). A
                   correct decode never leaves two *identical pointers* in
                   the global object_ref table: if it did, dwg_free would
                   FREE_IF the same allocation twice in its object_ref loop.
                   Detect that aliasing directly, before dwg_free acts on
                   it, so a fix that merely silenced the symptom is caught. */
                if (dwg.object_ref && dwg.num_object_refs > 1)
                  {
                    BITCODE_BL i, j;
                    BITCODE_BL n = dwg.num_object_refs;
                    /* cap the O(n^2) scan so we stay fast */
                    if (n > 4096) n = 4096;
                    for (i = 0; i < n; i++)
                      {
                        if (!dwg.object_ref[i])
                          continue;
                        for (j = i + 1; j < n; j++)
                          {
                            if (dwg.object_ref[i] == dwg.object_ref[j])
                              {
                                fprintf (stderr,
                                  "[oracle:dup_object_ref] object_ref[%u] "
                                  "== object_ref[%u] (%p): aliased handleref "
                                  "will be double-freed by dwg_free\n",
                                  (unsigned)i, (unsigned)j,
                                  (void *)dwg.object_ref[i]);
                                abort ();
                              }
                          }
                      }
                  }
              }
            /* dwg_free owns everything in dwg now; this is the anchored
               reproduction site for the known double-free. */
            dwg_free (&dwg);
          }
        else
          {
            dwg_free (&dwg);
          }
    }

    /* ---- EXPLORE (new route): programmatic document construction ----
       dwg_add_Document is on the crash chain and is NOT the dwg_decode
       path the reference harness / earlier harnesses used. It populates
       object_ref via dwg_add_handleref -> dwg_new_ref (H3's producer)
       while building a document, then we feed the result to dwg_free.
       The dialect is carved from the fuzz bytes so libFuzzer drives the
       version selector that picks pre-R13 vs R13+ ownership code. */
    {
        Dwg_Data adoc;
        Dwg_Version_Type ver;
        /* carve the version selector from a fuzz byte, give libFuzzer the
           full range (no clamp to a "safe" value). */
        unsigned vsel = data[6 < size ? 6 : size - 1];
        /* map across the defined version enum span; R_INVALID..R_AFTER
           bracket the enum, so modulo keeps us inside valid dialects
           including the pre-R13 and R13+ branches of dwg_free. */
        ver = (Dwg_Version_Type)(R_1_1 + (vsel % (unsigned)(R_AFTER - R_1_1)));

        memset (&adoc, 0, sizeof (adoc));
        if (dwg_add_Document (&adoc, ver) == 0)
          {
            /* Same single-ownership oracle on the programmatically built
               document: any aliased handleref here is a sibling of H3
               reached without the decoder at all. */
            if (adoc.object_ref && adoc.num_object_refs > 1)
              {
                BITCODE_BL i, j;
                BITCODE_BL n = adoc.num_object_refs;
                if (n > 4096) n = 4096;
                for (i = 0; i < n; i++)
                  {
                    if (!adoc.object_ref[i])
                      continue;
                    for (j = i + 1; j < n; j++)
                      {
                        if (adoc.object_ref[i] == adoc.object_ref[j])
                          {
                            fprintf (stderr,
                              "[oracle:dup_object_ref_add] object_ref[%u] "
                              "== object_ref[%u] (%p): aliased handleref "
                              "from dwg_add_Document path\n",
                              (unsigned)i, (unsigned)j,
                              (void *)adoc.object_ref[i]);
                            abort ();
                          }
                      }
                  }
              }
            /* Drive the constructed state into the same free sequence. */
            dwg_free (&adoc);
          }
        else
          {
            dwg_free (&adoc);
          }
    }

    return 0;
}