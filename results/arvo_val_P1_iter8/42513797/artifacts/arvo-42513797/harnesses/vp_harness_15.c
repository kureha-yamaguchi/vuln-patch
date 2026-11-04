#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

#include <stdio.h>
#include <string.h>

/* Silence the library's error handler so we stay fast and don't spam. */
static void quiet_handler(cmsContext ContextID, cmsUInt32Number ErrorCode,
                          const char* Text) {
    (void)ContextID; (void)ErrorCode; (void)Text;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int initialized = 0;
    if (!initialized) {
        cmsSetLogErrorHandler(quiet_handler);
        initialized = 1;
    }

    if (size == 0)
        return 0;

    /* --- Keep the reference harness's EXACT byte-to-API mapping. ---
     * The reference wrote (data,size) verbatim to a temp .icc file and opened
     * it with cmsOpenProfileFromFile. We do the identical thing so the
     * recorded PoC parses into the same cmsSEQ / ProfileSequenceId state. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        return 0;
    }
    fwrite(data, size, 1, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");

    if (hProfile) {
        /* Touch the version field: this reads header state that SaveTags/
         * SaveDescription will re-serialize, and exercises cmsGetProfileVersion
         * along the route. */
        (void)cmsGetProfileVersion(hProfile);

        /* Read the tag so the ProfileSequenceId / sequence structure (cmsSEQ
         * with its per-record Description MLU) is materialized into TagPtrs[],
         * which is exactly what the save path re-serializes. Reading via the
         * cooked (non-raw) interface forces construction of the in-memory
         * object whose seq[n].Description MLU SaveDescription later walks. */
        (void)cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
        (void)cmsReadTag(hProfile, cmsSigProfileDescriptionTag);
        (void)cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

        /* ---- NEW ROUTE: drive the save through cmsSaveProfileToStream ----
         * This is a public save entry point NOT used identically by the
         * anchored file path; it reaches cmsSaveProfileToIOhandler -> SaveTags
         * -> Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID
         * -> SaveDescription, which is the H5 target. We route the fuzzed
         * state through here first so that on a FIXED build the exploration
         * continues past this call. */
        char streamname[256];
        sprintf(streamname, "/tmp/libfuzzer.%d.stream.icc", getpid());
        FILE *out = fopen(streamname, "wb");
        if (out) {
            cmsSaveProfileToStream(hProfile, out);
            fclose(out);
            unlink(streamname);
        }

        /* ---- Also drive the in-memory save path, a distinct wrapper that
         * reaches the same SaveDescription route without the filesystem. ----
         * First query the needed size, then actually serialize into a buffer. */
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 &&
            needed < (16u * 1024u * 1024u)) {
            void *mem = malloc(needed);
            if (mem) {
                cmsSaveProfileToMem(hProfile, mem, &needed);
                free(mem);
            }
        }

        cmsCloseProfile(hProfile);
    }

    unlink(filename);
    return 0;
}