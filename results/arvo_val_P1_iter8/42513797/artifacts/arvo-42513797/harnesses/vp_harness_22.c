#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/* H5: SaveDescription route.
 *
 * Anchor: keep the reference harness byte-to-API mapping EXACTLY -
 *   write (data,size) verbatim to a temp file, open with
 *   cmsOpenProfileFromFile(filename, "r").
 *
 * Explore: before the anchored cmsSaveProfileToFile, drive the same
 *   parsed profile state through cmsSaveProfileToMem - a public save
 *   entry point not exercised by the file path in the reference harness.
 *   Both routes funnel through cmsSaveProfileToIOhandler -> SaveTags ->
 *   Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID ->
 *   SaveDescription, re-serializing a ProfileSequenceId tag whose
 *   per-record Description MLU may be missing/corrupt while the count
 *   field drives the per-index dereference.
 *
 *   cmsSaveProfileToMem owns no FILE*, so there is no ownership/double
 *   -free hazard; the library allocates and we free our own buffer.
 */

static int g_init = 0;

static void silent_log(cmsContext ContextID, cmsUInt32Number ErrorCode,
                       const char* Text) {
    (void)ContextID; (void)ErrorCode; (void)Text;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    if (!g_init) {
        cmsSetLogErrorHandler(silent_log);
        g_init = 1;
    }

    /* --- Anchor: identical byte-to-API mapping as the reference harness --- */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");

    if (hProfile) {
        /* Touch a couple of tags the way the reference harness does, so the
         * parsed state (including any ProfileSequenceId / description MLUs)
         * is materialised exactly as in the original crash trace. */
        char tagBuffer[4];
        cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, tagBuffer, 4);
        cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, NULL, 0);
        cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
        cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

        /* --- Explore first: NEW ROUTE via cmsSaveProfileToMem --- */
        /* Query size, then serialize into our own buffer. The library
         * allocates nothing we must keep; it owns no FILE* here. */
        cmsUInt32Number BytesNeeded = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &BytesNeeded) &&
            BytesNeeded > 0 && BytesNeeded < (cmsUInt32Number)(64u * 1024u * 1024u)) {
            void *mem = malloc(BytesNeeded);
            if (mem) {
                /* This drives cmsSaveProfileToIOhandler -> SaveTags ->
                 * Type_ProfileSequenceId_Write -> WritePositionTable ->
                 * WriteSeqID -> SaveDescription with the fuzzed tag. */
                cmsSaveProfileToMem(hProfile, mem, &BytesNeeded);
                free(mem);
            }
        }

        /* --- Anchor route: the exact call the reference harness makes --- */
        cmsSaveProfileToFile(hProfile, "random.icc");

        cmsCloseProfile(hProfile);
    }

    unlink(filename);
    return 0;
}