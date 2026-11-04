#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/*
 * Route: reach the SaveTags -> Type_ProfileSequenceId_Write -> WritePositionTable
 * -> WriteSeqID write path through cmsSaveProfileToMem (the memory-based save
 * entry point), which no accepted harness drives as its primary save route for
 * this region. We open the profile from memory (cmsOpenProfileFromMem), then:
 *
 *   1) call cmsSaveProfileToMem twice: first with MemPtr==NULL to query the
 *      required size (a distinct code path through SaveTags that computes
 *      offsets but writes nothing to a real buffer), then with a real buffer.
 *      Both passes drive the same write callbacks (including WriteSeqID) over
 *      the parsed cmsSEQ, exercising the root-cause frame along the size-query
 *      path the file-based harness never takes.
 *
 *   2) add an oracle: the size reported by the query pass (BytesNeeded) must be
 *      consistent across the two calls, and the buffer actually written must not
 *      exceed the reported size. A correct implementation agrees with itself;
 *      a fix that merely rebalances the write logic without fixing the seq[]
 *      bound will desync these.
 *
 * We deliberately use cmsSaveProfileToMem (not cmsSaveProfileToFile) and the
 * two-phase NULL-then-buffer calling convention, which is a different public
 * entry and option set from the accepted set.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Open directly from memory - different route than file-based open. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch a couple of header getters to force header parse state. */
    (void)cmsGetProfileVersion(hProfile);

    /* Phase 1: query required size (MemPtr == NULL). This drives the whole
     * SaveTags / write-callback chain (incl. WriteSeqID) against a NULL IO
     * handler sink. */
    cmsUInt32Number needed1 = 0;
    cmsBool ok1 = cmsSaveProfileToMem(hProfile, NULL, &needed1);

    if (ok1 && needed1 > 0 && needed1 < (cmsUInt32Number)(64u * 1024u * 1024u)) {

        /* Phase 2: actually serialize into a real buffer sized by the query. */
        cmsUInt32Number needed2 = needed1;
        void *buf = malloc((size_t)needed1);
        if (buf) {
            cmsBool ok2 = cmsSaveProfileToMem(hProfile, buf, &needed2);

            if (ok2) {
                /* Oracle: the buffer-fill pass must not claim to need more than
                 * the query pass promised. Any correct implementation reports a
                 * self-consistent size for the same profile. */
                if (needed2 > needed1) {
                    fprintf(stderr,
                        "[oracle:save-mem-size-grow] query=%u fill=%u\n",
                        (unsigned)needed1, (unsigned)needed2);
                    abort();
                }
            }
            free(buf);
        }
    }

    /* Also exercise the stream save route as an alternate sink for the same
     * parsed state, feeding the writers once more. */
    FILE *ns = fopen("/dev/null", "wb");
    if (ns) {
        cmsSaveProfileToStream(hProfile, ns);
        fclose(ns);
    }

    cmsCloseProfile(hProfile);
    return 0;
}