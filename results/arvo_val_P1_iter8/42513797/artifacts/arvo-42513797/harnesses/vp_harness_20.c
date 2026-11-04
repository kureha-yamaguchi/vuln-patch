#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* H5 route into SaveDescription via the same open-then-save path as the PoC.
 * Anchor: feed raw (data,size) to cmsOpenProfileFromFile exactly like the
 * reference harness, then drive cmsSaveProfileToFile (the recorded crash path).
 * New route: before that, exercise cmsSaveProfileToMem (sizing + real buffer),
 * a public entry point no accepted harness in this set reaches as a real
 * re-serialization route. Both paths funnel through SaveTags ->
 * Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID ->
 * SaveDescription, where Seq->seq[n].Description is dereferenced under the
 * same unchecked count assumption.
 */

static void silent_handler(cmsContext id, cmsUInt32Number code, const char* txt) {
    (void)id; (void)code; (void)txt;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        cmsSetLogErrorHandler(silent_handler);
        inited = 1;
    }

    if (size == 0)
        return 0;

    /* Keep the reference harness's byte-to-API mapping EXACTLY:
     * raw bytes -> file -> cmsOpenProfileFromFile(..., "r"). */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");

    if (hProfile) {
        /* Touch the tag so that the parsed ProfileSequenceId / description
         * structures are realized exactly as in the reference harness. */
        char tagBuffer[4];
        cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, tagBuffer, 4);
        cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

        /* NEW ROUTE: in-memory save path. This re-serializes every tag via
         * SaveTags -> Type_ProfileSequenceId_Write -> WritePositionTable ->
         * WriteSeqID -> SaveDescription, without touching the filesystem and
         * without the library owning any FILE* we must free. First pass sizes,
         * second pass writes into our own buffer. */
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {
            void *mem = malloc(needed);
            if (mem) {
                cmsUInt32Number got = needed;
                cmsSaveProfileToMem(hProfile, mem, &got);
                free(mem);
            }
        }

        /* ANCHOR: the exact recorded crash path. This is what the PoC hits. */
        cmsSaveProfileToFile(hProfile, "random.icc");

        cmsCloseProfile(hProfile);
    }

    unlink(filename);
    remove("random.icc");

    return 0;
}