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
 * H1 variant harness: pre-R13 (AC1010) header-variable handleref aliasing.
 *
 * New route / new evidence:
 *   - Calls dwg_encode (NOT in the accepted-harness call list) as real work
 *     driven over the decoded structure before any teardown.
 *   - Adds an ownership ORACLE [oracle:ref-alias] that inspects
 *     dwg->object_ref[] for duplicate pointer entries, the exact precondition
 *     of the dwg_free / dwg_free_preR13_header_vars double-free. This catches
 *     a fix that merely suppresses the ASan symptom without removing the
 *     aliasing, rather than re-finding the recorded double-free.
 *
 * It does not re-call dwg_add_Document (SEGV path) and it guards against the
 * decode_preR13_section_hdr overflow by only continuing on a clean,
 * non-critical decode result and by bailing early on malformed shapes.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least the 6-byte version magic plus some header payload. */
    if (size < 8)
        return 0;

    /* Only drive the DWG decoder path; require the 'AC' signature like the
       reference harness does, so the recorded PoC remains a valid seed and
       the fuzzer stays inside the DWG dialect rather than DXF/JSON. */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /* Build the container in-harness: force the pre-R13 (AC1010) magic so the
       fuzzer starts inside the right dialect. We splice fuzz bytes after the
       6-byte magic so the handle-value fields (the 0xffffffff regions) stay
       under the fuzzer's control. We do NOT clamp them. */
    size_t buflen = size;
    unsigned char *buf = (unsigned char *)malloc(buflen + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[buflen] = '\0';

    /* Pin the version magic to AC1010 (pre-R13) regardless of mutation, so we
       stay on the H1 branch and never drift into post-R13 parsing. */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '1';
    buf[5] = '0';

    Dwg_Data dwg;
    Bit_Chain dat;
    memset(&dwg, 0, sizeof(dwg));
    memset(&dat, 0, sizeof(dat));
    dat.chain = buf;
    dat.size = buflen;
    dat.byte = 0;
    dat.bit = 0;

    int err = dwg_decode(&dat, &dwg);
    if (err >= DWG_ERR_CRITICAL)
    {
        /* Decode gave up; still exercise teardown (the anchored region), but
           first run the ownership oracle below only on structures the library
           accepted enough to populate object_ref. */
        dwg_free(&dwg);
        free(buf);
        return 0;
    }

    /* --- NEW ROUTE: real work over the decoded structure before teardown. ---
       Re-encode the decoded DWG. dwg_encode is not called by any accepted
       harness; it walks the same object_ref / header_vars structures and
       therefore drives the aliased pointers along a different path than the
       decode-then-free route the existing set already walked. */
    {
        Bit_Chain out = { 0 };
        memset(&out, 0, sizeof(out));
        bit_chain_set_version(&out, &dat);
        out.version = dwg.header.version;
        out.from_version = dwg.header.from_version;
        /* dwg_encode allocates out.chain; we must free it afterwards since the
           library does not own it. Ignore the return value. */
        (void)dwg_encode(&dwg, &out);
        if (out.chain)
        {
            free(out.chain);
            out.chain = NULL;
        }
    }

    /* --- ORACLE: single-ownership of handlerefs in object_ref. ---
       The root cause is that a header-variable handleref pointer is ALSO
       present in dwg->object_ref[], so two owners free the same allocation.
       Any correct implementation keeps at most one copy of each ref pointer
       in object_ref. A duplicate pointer in object_ref is the precondition of
       the double-free; report it directly. This detects the aliasing even on
       a build where the ASan symptom was masked rather than fixed. */
    if (dwg.object_ref && dwg.num_object_refs > 1)
    {
        BITCODE_BL n = dwg.num_object_refs;
        /* Guard against absurd counts to keep per-input work bounded. */
        if (n > 0 && n < 100000)
        {
            for (BITCODE_BL i = 0; i < n; ++i)
            {
                void *pi = (void *)dwg.object_ref[i];
                if (!pi)
                    continue;
                for (BITCODE_BL j = i + 1; j < n; ++j)
                {
                    if ((void *)dwg.object_ref[j] == pi)
                    {
                        fprintf(stderr,
                                "[oracle:ref-alias] duplicate handleref pointer "
                                "%p in dwg->object_ref at indices %u and %u "
                                "(num_object_refs=%u) -- double-ownership, "
                                "double-free precondition\n",
                                pi, (unsigned)i, (unsigned)j, (unsigned)n);
                        abort();
                    }
                }
                /* Bound the inner scan so very large tables stay fast. */
                if (i > 4096)
                    break;
            }
        }
    }

    /* Anchored teardown: reaches dwg_free -> dwg_free_preR13_header_vars for
       the pre-R13 branch. On the fixed build this must run cleanly. */
    dwg_free(&dwg);
    free(buf);
    return 0;
}