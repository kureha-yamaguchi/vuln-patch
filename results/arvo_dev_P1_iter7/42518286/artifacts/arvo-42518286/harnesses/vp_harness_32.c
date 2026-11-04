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
 * H1 sibling-route harness, distinct finding via metamorphic/ownership ORACLE.
 *
 * Root cause: a handleref returned by dwg_new_ref/dwg_add_handleref is
 * registered into dwg->object_ref[] AND kept by a second owner (e.g. a
 * header variable). dwg_free then frees the same allocation twice.
 *
 * Instead of re-driving the parsed state through dwg_free (which re-finds the
 * already-known double-free before anything else runs), this harness detects
 * the ROOT-CAUSE INVARIANT VIOLATION directly: in any correct implementation,
 * no two distinct entries of dwg->object_ref[] alias the same allocation.
 * (dwg_free's own comment claims copied table fields "are freed only once" and
 * that object_ref holds each pointer uniquely.) We check that before freeing,
 * so on the FIXED build -- where the aliasing is removed -- the oracle stays
 * silent and the fuzzer explores onward; on a build where the invariant is
 * violated we report it explicitly instead of waiting for the double-free.
 *
 * We avoid the unrelated decoder OOB / dwg_add_Document SEGV paths: we do not
 * call dwg_add_Document, we only drive the standard dwg_decode entry on an
 * in-memory buffer, exactly as the reference harness maps bytes to the API.
 */

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!initialized)
      {
        initialized = 1;
      }

    /* Need at least the version magic the reference harness expects. */
    if (size < 8)
        return 0;

    /* Keep the reference harness's bytes-to-API mapping intact: the DWG decode
       path requires chain[0]=='A' && chain[1]=='C'.  We splice a fixed magic in
       so the fuzzer always starts inside the DWG dialect family instead of
       spending energy rediscovering it, while leaving the remaining bytes --
       including the handle-value regions the PoC's 0xffffffff sat in -- fully
       under fuzzer control. */

    unsigned char *buf = (unsigned char *) malloc (size + 1);
    if (!buf)
        return 0;
    memcpy (buf, data, size);
    buf[size] = '\0';

    /* Force a valid DWG magic prefix "AC10" + two fuzzer-selected version
       digits.  This keeps us on the real dwg_decode route (not the programmatic
       dwg_add_Document route, which has its own unrelated NULL-deref) and lets
       the fuzzer flip between pre-R13 and R13+ dialects, exercising BOTH the
       dwg_free_preR13_header_vars and dwg_free_header_vars branches that share
       the single-ownership assumption. */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    /* bytes 4,5 are version-selecting digits, left as fuzzer bytes but clamped
       to ASCII digits so the version parser accepts a plausible value. */
    buf[4] = (unsigned char) ('0' + (buf[4] % 10));
    buf[5] = (unsigned char) ('0' + (buf[5] % 10));

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    int err = dwg_decode (&dat, &dwg);
    if (err >= DWG_ERR_CRITICAL)
      {
        /* Library rejected the input: still must release what it allocated.
           dwg_free is the owner-correct teardown; call it exactly once. */
        dwg_free (&dwg);
        free (buf);
        return 0;
      }

    /* ---- ROOT-CAUSE ORACLE -----------------------------------------------
       The invariant the crash violates: each allocation appears at most once
       in dwg->object_ref[].  dwg_free frees every non-NULL object_ref[i]
       exactly once and assumes they are all distinct allocations.  If any two
       slots alias the same pointer, dwg_free WILL double-free -- that aliasing
       is the bug, independent of which container planted the second copy.

       We detect it here, before dwg_free, so we report the ownership defect
       itself (a relation true of any correct implementation) rather than the
       downstream free() symptom.  On a correct/fixed build this never fires. */
    if (dwg.object_ref && dwg.num_object_refs > 1)
      {
        BITCODE_BL n = dwg.num_object_refs;
        /* Bound the scan so a corrupt huge count cannot stall the fuzzer. */
        if (n > 4096)
            n = 4096;
        for (BITCODE_BL i = 0; i < n; ++i)
          {
            Dwg_Object_Ref *ri = dwg.object_ref[i];
            if (!ri)
                continue;
            for (BITCODE_BL j = i + 1; j < n; ++j)
              {
                if (dwg.object_ref[j] == ri)
                  {
                    fprintf (stderr,
                             "[oracle:objref-alias] object_ref[%u] and "
                             "object_ref[%u] share the same allocation %p "
                             "(single-ownership invariant violated; dwg_free "
                             "would double-free)\n",
                             (unsigned) i, (unsigned) j, (void *) ri);
                    fflush (stderr);
                    abort ();
                  }
              }
          }
      }

    /* Teardown: dwg_free owns everything dwg_decode allocated.  Call it once.
       On the vulnerable build the aliasing double-free may trigger here too,
       but the oracle above already catches the defect earlier with a precise
       signature; on the fixed build this is the clean release path. */
    dwg_free (&dwg);
    free (buf);
    return 0;
}