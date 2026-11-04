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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need enough for the pre-R13 version magic plus some handle-bearing tail. */
    if (size < 11)
        return 0;

    /* Only drive the DWG decode path (the dialect that reaches
       dwg_add_handleref / object_ref aliasing). Keep the container shape
       anchored to the PoC: "AC10xx" magic at the front so dwg_decode takes
       the pre-R13 branch, and splice fuzz bytes into the fields beyond it. */
    if (!(data[0] == 'A' && data[1] == 'C'))
        return 0;

    /* Build an in-memory buffer whose first 6 bytes force the pre-R13 branch
       ("AC1010"), and whose remaining bytes are the fuzzer-owned payload that
       populates the header-variable / entity handle fields. We do NOT clamp
       the handle bytes: the whole range is given to the fuzzer. */
    size_t n = size;
    unsigned char *buf = (unsigned char *)malloc(n);
    if (!buf)
        return 0;
    memcpy(buf, data, n);
    /* Pin the version magic to the pre-R13 dialect, overriding whatever the
       fuzzer put in AC10?? so we start inside the right branch instead of
       having to discover it. */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '1';
    buf[5] = '0';

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset(&dwg, 0, sizeof(dwg));
    dat.chain = buf;
    dat.size = n;

    if (dwg_decode(&dat, &dwg) >= DWG_ERR_CRITICAL) {
        dwg_free(&dwg);
        free(buf);
        return 0;
    }

    /* NEW ROUTE: before teardown, walk the decoded objects through the
       region functions no accepted harness has exercised yet:
       dwg_obj_is_control and dwg_free_object are reached by dwg_free, but we
       also drive dwg_obj_is_control here directly as an inspection pass on the
       live, decoded state. This forces the same handle-bearing objects to be
       classified before dwg_free frees them. */
    {
        BITCODE_BL i;
        for (i = 0; i < dwg.num_objects; ++i) {
            /* Public classifier over every decoded object. This touches the
               control/non-control split that governs which free loop frees
               each object's handlerefs. */
            (void)dwg_obj_is_control(&dwg.object[i]);
        }
    }

    /* ORACLE: the root cause is the single-ownership assumption for
       handlerefs. dwg_add_handleref / dwg_new_ref register a ref into the
       global object_ref[] table while the SAME pointer is also stored in some
       owning struct (e.g. a header variable). dwg_free frees object_ref[]
       entries exactly once each; if the same pointer appears TWICE inside
       object_ref[] itself, dwg_free will free it twice -> double free.
       No sanitizer flags this before the free actually happens; we detect the
       aliasing precondition directly on the live table. A correct
       implementation never stores the identical allocation twice in
       object_ref[]. */
    if (dwg.object_ref && dwg.num_object_refs > 1) {
        BITCODE_BL i, j;
        /* Keep this cheap: cap the quadratic scan so the fuzzer stays fast. */
        BITCODE_BL lim = dwg.num_object_refs;
        if (lim > 512)
            lim = 512;
        for (i = 0; i < lim; ++i) {
            Dwg_Object_Ref *ri = dwg.object_ref[i];
            if (!ri)
                continue;
            for (j = i + 1; j < lim; ++j) {
                if (dwg.object_ref[j] == ri) {
                    fprintf(stderr,
                            "[oracle:objref-alias] object_ref[%u] and "
                            "object_ref[%u] alias the same handleref %p; "
                            "dwg_free would double-free it\n",
                            (unsigned)i, (unsigned)j, (void *)ri);
                    /* Do not call dwg_free here: the aliasing is already a
                       proven double-free precondition and freeing would just
                       reproduce the symptom via ASan. Report and stop. */
                    abort();
                }
            }
        }
    }

    /* ANCHOR: finally reach the crash frame through the public teardown,
       exercising the same aliased-object_ref free the PoC drives. On the
       fixed build this runs to completion and lets the fuzzer explore the
       new route above. */
    dwg_free(&dwg);
    free(buf);
    return 0;
}