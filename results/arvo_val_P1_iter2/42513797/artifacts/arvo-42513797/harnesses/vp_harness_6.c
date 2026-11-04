#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Anchor: open the profile straight from memory (same bytes-to-API mapping
       as the PoC seed — the raw ICC blob — but via the memory opener, a route
       distinct from the file-based reference harness). */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch version so cmsGetProfileVersion is on this route's trace. */
    (void) cmsGetProfileVersion(hProfile);

    /*
     * NEW ROUTE INTO THE REGION:
     * cmsSaveProfileToMem two-pass serialization.
     *
     * Pass A: BytesNeeded query (MemPtr == NULL). This runs the whole
     *   cmsSaveProfileToIOhandler / SaveTags / WritePositionTable / WriteSeqID
     *   machinery once to size the output, with io==NULL on the second internal
     *   pass. This is a different allocation/offset code path than the plain
     *   cmsSaveProfileToFile route the earlier harness drove.
     *
     * Pass B: actual serialization into a heap buffer we size from pass A.
     *
     * This drives the same under-fuzzed write handlers along the memory sink,
     * and reaches WriteSeqID via Type_ProfileSequenceId_Write exactly as the
     * original crash did, but entered through cmsSaveProfileToMem rather than
     * cmsSaveProfileToFile.
     */
    cmsUInt32Number needed = 0;
    cmsBool okA = cmsSaveProfileToMem(hProfile, NULL, &needed);

    if (okA && needed > 0 && needed < (cmsUInt32Number)(64u * 1024u * 1024u)) {
        void* buf = malloc(needed);
        if (buf) {
            cmsUInt32Number produced = needed;
            cmsBool okB = cmsSaveProfileToMem(hProfile, buf, &produced);

            /*
             * METAMORPHIC ORACLE:
             * A correct two-pass serializer must report the same byte count on
             * the sizing pass and the writing pass for the same profile state.
             * If the amount actually written differs from the amount quoted,
             * the offset/size bookkeeping in WritePositionTable / SaveTags has
             * disagreed with itself — the exact class of bug the crash frames
             * live in (stale sizes/offsets, Seq->n mismatches). ASan may not
             * flag this if the overrun happens to land in valid heap, so we
             * check it explicitly.
             */
            if (okB && produced != needed) {
                fprintf(stderr,
                        "[oracle:savemem-size-mismatch] sizing pass quoted %u "
                        "but writing pass reported %u\n",
                        (unsigned)needed, (unsigned)produced);
                abort();
            }

            free(buf);
        }
    }

    /*
     * Secondary sink on the same parsed state: serialize to a real FILE* via
     * cmsSaveProfileToStream. This re-enters SaveTags/WriteSeqID through yet
     * another public entry point, re-exercising the write handlers with a
     * stream IO handler. Driving the same profile through a second save also
     * probes re-entrant / repeated serialization of the identical tag set.
     */
    {
        char filename[256];
        snprintf(filename, sizeof(filename), "/tmp/cmsfuzz.%d.icc", (int)getpid_portable());
        FILE* fp = fopen(filename, "wb");
        if (fp) {
            cmsSaveProfileToStream(hProfile, fp);
            fclose(fp);
            remove(filename);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}