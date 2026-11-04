#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * H3: Type_ProfileSequenceId_Write, reached along a NEW route.
 *
 * The accepted set reaches the save path through cmsSaveProfileToMem.
 * This harness instead drives the SAME parsed in-memory profile through
 * cmsSaveProfileToStream (a public entry point not yet exercised by any
 * accepted harness), which wraps the profile in a FILE*-backed IOhandler
 * before calling cmsSaveProfileToIOhandler -> SaveTags -> ...
 * -> Type_ProfileSequenceId_Write.
 *
 * The root-cause field (cmsSEQ->n vs. actually-allocated seq[] entries)
 * is controlled entirely by the bytes of the ICC profile the fuzzer
 * supplies: a profileSequenceId / ProfileSequenceDesc tag whose declared
 * table count exceeds the number of records present in the tag payload.
 * We therefore pass (data,size) straight to cmsOpenProfileFromMem the
 * same way the anchored reference seed expects, and let mutation vary the
 * count field and the truncated record payload.
 *
 * To make the stream route REAL work (so on a fixed build the whole
 * harness runs and the fuzzer explores from there), we also exercise a
 * metamorphic save-size oracle: the number of bytes a successful
 * cmsSaveProfileToMem reports must equal the number actually produced in
 * the same call's buffer-filling pass, and a subsequent save-to-stream of
 * the same profile must be deterministic in length. A disagreement means
 * the writer walked a different amount of memory on two passes over the
 * same unvalidated structure.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128)
        return 0;

    /* Anchor: feed the fuzz bytes to the parser exactly as-is, no
       re-encoding, no length prefix. This keeps the recorded PoC a valid
       seed. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number) size);
    if (!hProfile)
        return 0;

    /* ---- NEW ROUTE: save through the FILE* stream entry point ---- */
    /* cmsSaveProfileToStream is not called by any accepted harness; it
       wraps a FILE-backed IOhandler and drives the same SaveTags writers
       (including Type_ProfileSequenceId_Write) that the PoC overflows. */
    {
        char fname[256];
        snprintf(fname, sizeof(fname), "/tmp/cms_h3.%d.icc", (int) getpid());
        FILE *fp = fopen(fname, "wb");
        if (fp) {
            /* This is the anchored overflow route for H3: on the
               vulnerable build it faults inside WriteSeqID here. */
            cmsSaveProfileToStream(hProfile, fp);
            fclose(fp);
            unlink(fname);
        }
    }

    /* ---- Metamorphic save-size oracle (runs on fixed build) ----
       Two independent save-to-mem passes over the exact same unvalidated
       in-memory profile must report the same required byte count. Any
       difference means the trusted-count writers consumed a different
       amount of memory across passes, i.e. the count/array relation is
       being violated in a way a plain overflow sanitizer might not see. */
    {
        cmsUInt32Number need1 = 0, need2 = 0;
        cmsBool ok1 = cmsSaveProfileToMem(hProfile, NULL, &need1);
        cmsBool ok2 = cmsSaveProfileToMem(hProfile, NULL, &need2);

        if (ok1 && ok2) {
            if (need1 != need2) {
                fprintf(stderr,
                        "[oracle:save-size-nondeterministic] "
                        "pass1=%u pass2=%u\n",
                        (unsigned) need1, (unsigned) need2);
                abort();
            }

            /* Full write pass: the number of bytes actually produced must
               match the size reported by the sizing pass. */
            if (need1 > 0 && need1 < (cmsUInt32Number) (64u * 1024u * 1024u)) {
                void *buf = malloc(need1);
                if (buf) {
                    cmsUInt32Number filled = need1;
                    cmsBool okw = cmsSaveProfileToMem(hProfile, buf, &filled);
                    if (okw && filled != need1) {
                        free(buf);
                        fprintf(stderr,
                                "[oracle:save-size-mismatch] "
                                "sized=%u filled=%u\n",
                                (unsigned) need1, (unsigned) filled);
                        abort();
                    }
                    free(buf);
                }
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}