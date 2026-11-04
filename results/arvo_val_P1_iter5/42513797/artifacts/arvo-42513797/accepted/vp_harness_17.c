#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

static void init_once(void) {
    static int done = 0;
    if (!done) {
        cmsSetLogErrorHandler(NULL);
        done = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    init_once();

    /* Keep the reference harness's byte-to-API mapping for the PoC:
       the whole buffer is the ICC profile image, passed unmodified.
       cmsOpenProfileFromMem(data,size) is the in-memory equivalent of
       cmsOpenProfileFromFile(file-containing-data, "r"). */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((void*)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch the same tag-read calls the reference harness makes so the
       in-memory profile state is populated the same way before saving. */
    char tagBuffer[4];
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

    /* --- NEW ROUTE #1: cmsSaveProfileToStream (not used as a primary save
       path by the accepted set). This drives cmsSaveProfileToIOhandler ->
       SaveTags -> Type_ProfileSequenceId_Write -> WritePositionTable ->
       WriteSeqID through a real FILE* IOhandler, a distinct dispatch from
       the NULL/mem handlers. */
    FILE* stream = tmpfile();
    if (stream) {
        cmsSaveProfileToStream(hProfile, stream);
        fclose(stream);
    }

    /* --- NEW ROUTE #2 + metamorphic oracle: save to memory twice and
       compare. For any correct implementation, re-saving a freshly-saved
       profile's in-memory structure must yield a deterministic size; a
       writer that walks a trusted-but-wrong seq[] count produces a
       size that depends on heap garbage, so size1 != size2 flags a bug
       that may not itself crash under ASAN. */
    cmsUInt32Number needed1 = 0, needed2 = 0;

    /* First pass: query size only (NULL buffer). This runs the full
       SaveTags writer dispatch for every supported tag including the
       sequence writer that is the crash site. */
    if (cmsSaveProfileToMem(hProfile, NULL, &needed1) && needed1 > 0) {

        /* Sanity bound to avoid absurd allocations from a corrupt count. */
        if (needed1 <= (64u * 1024u * 1024u)) {
            void* buf1 = malloc(needed1);
            if (buf1) {
                cmsUInt32Number cap1 = needed1;
                if (cmsSaveProfileToMem(hProfile, buf1, &cap1)) {

                    /* Idempotence: query the size again. It must match the
                       first query exactly for a well-formed in-memory model. */
                    if (cmsSaveProfileToMem(hProfile, NULL, &needed2)) {
                        if (needed2 != needed1) {
                            fprintf(stderr,
                                "[oracle:save-size-nondeterministic] "
                                "needed1=%u needed2=%u\n",
                                (unsigned)needed1, (unsigned)needed2);
                            abort();
                        }
                    }
                }
                free(buf1);
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}