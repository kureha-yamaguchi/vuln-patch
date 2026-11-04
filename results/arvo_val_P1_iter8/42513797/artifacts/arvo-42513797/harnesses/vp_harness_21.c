#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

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

    /* Anchor: feed the PoC bytes to the open API exactly as the reference
     * harness does (no prefix, no re-encoding, raw buffer). */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch the read side the same way the reference harness does. */
    char tagBuffer[4];
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

    /* NEW ROUTE #1: two-pass cmsSaveProfileToMem. First query required size,
     * then actually serialize into a buffer. This drives SaveTags ->
     * Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID ->
     * SaveDescription (H5) on the vulnerable build. */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 && needed < (64u * 1024u * 1024u)) {
        void *mem = malloc(needed);
        if (mem) {
            cmsUInt32Number needed2 = needed;
            cmsBool ok = cmsSaveProfileToMem(hProfile, mem, &needed2);

            /* Metamorphic oracle: the second pass must not claim to need more
             * bytes than the first pass reported. Any correct implementation
             * that sized the buffer in pass #1 must fit (or fail) in pass #2. */
            if (ok && needed2 > needed) {
                fprintf(stderr, "[oracle:savemem-size] pass2 needed=%u > pass1 needed=%u\n",
                        (unsigned)needed2, (unsigned)needed);
                abort();
            }
            free(mem);
        }
    }

    /* NEW ROUTE #2: cmsSaveProfileToStream. The library wraps the FILE* in its
     * own IO handler and closes it internally via cmsCloseIOhandler/FileClose,
     * so we must NOT fclose() it ourselves (that caused the earlier double
     * free). We hand ownership to the library and never touch 'out' again. */
    {
        char fname[256];
        snprintf(fname, sizeof(fname), "/tmp/libfuzzer.stream.%d.icc", (int)getpid());
        FILE *out = fopen(fname, "wb");
        if (out) {
            /* Ownership transfers to lcms; do not fclose(out). */
            cmsSaveProfileToStream(hProfile, out);
            unlink(fname);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}