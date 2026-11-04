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

/* dwg_bmp is a public API declared in dwg.h:
   EXPORT unsigned char *dwg_bmp (const Dwg_Data *, BITCODE_RL *); */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    /* Need enough bytes to form a recognizable pre-R13 container.
       The reference harness only decodes if chain[0]=='A' && chain[1]=='C'. */
    if (size < 16)
        return 0;

    /* Build the variant container in the harness: force AC1010 (pre-R13)
       magic so the library takes the preR13 branch, then splice the fuzz
       bytes into the record/section fields the fuzzer owns. We do NOT clamp
       the handle-ish bytes; the fuzzer gets the full range of everything
       after the magic. */
    unsigned char *buf = (unsigned char *)malloc(size + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    /* Fixed magic for the pre-R13 dialect. */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '1';
    buf[5] = '0';
    buf[6] = ' ';

    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    memset(&dwg, 0, sizeof(dwg));

    /* Only enter the region through dwg_decode when the magic matches, mirroring
       the reference harness's bytes->API mapping so the recorded PoC remains a
       valid seed. */
    if (!(dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C'))
      {
        free(buf);
        return 0;
      }

    if (dwg_decode(&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free(&dwg);
        free(buf);
        return 0;
      }

    /* NEW ROUTE: exercise the public thumbnail/bmp extraction API before the
       anchored teardown. dwg_bmp walks the decoded Dwg_Data independently of
       the parse path that produced the unrelated section_hdr overflow, and is
       not called by any accepted harness. This drives real work through a
       distinct public entry point into the same decoded state. */
    {
        BITCODE_RL bmpsize = 0;
        unsigned char *bmp = dwg_bmp(&dwg, &bmpsize);
        /* bmp points into dwg->thumbnail.chain (library-owned) or is NULL;
           do not free it. Touch the size to keep the call live. */
        if (bmp && bmpsize == 0xffffffffu)
          {
            /* benign no-op to prevent the call from being optimized away */
            volatile unsigned char c = bmp[0];
            (void)c;
          }
    }

    /* ORACLE: the root cause is single-ownership violation — a handleref
       pointer stored in dwg->object_ref[] that is ALSO stored elsewhere and
       thus freed twice. A correct implementation keeps every live pointer in
       object_ref[] distinct (no two entries alias the same allocation), and no
       entry is NULL-then-nonNULL aliasing. Detect duplicate pointers in the
       global ref table directly; that aliasing is exactly what dwg_free will
       double-free. This catches a fix that merely suppressed the symptom but
       left the aliasing in place. Keep it O(n^2) but bounded. */
    if (dwg.object_ref && dwg.num_object_refs)
      {
        BITCODE_BL n = dwg.num_object_refs;
        /* bound the scan so per-input work stays small/fast */
        if (n > 2048)
            n = 2048;
        for (BITCODE_BL i = 0; i < n; ++i)
          {
            void *pi = (void *)dwg.object_ref[i];
            if (!pi)
                continue;
            for (BITCODE_BL j = i + 1; j < n; ++j)
              {
                if (pi == (void *)dwg.object_ref[j])
                  {
                    fprintf(stderr,
                            "[oracle:objref-alias] object_ref[%u] and object_ref[%u] "
                            "alias the same handleref %p (double-free pending)\n",
                            (unsigned)i, (unsigned)j, pi);
                    abort();
                  }
              }
          }
      }

    /* Anchored teardown: reach dwg_free along the decoded pre-R13 state.
       On the fixed build this must run to completion; on the vulnerable build
       the double-free manifests here (or the oracle fired above). */
    dwg_free(&dwg);
    free(buf);
    return 0;
}