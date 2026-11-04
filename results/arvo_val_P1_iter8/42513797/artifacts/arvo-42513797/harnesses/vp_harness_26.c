#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* Silence the library's error handler so we don't spend time formatting
   error strings on the many malformed inputs the fuzzer produces. */
static void QuietLog(cmsContext ContextID, cmsUInt32Number ErrorCode,
                     const char* Text) {
    (void)ContextID; (void)ErrorCode; (void)Text;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        cmsSetLogErrorHandler(QuietLog);
        inited = 1;
    }

    if (size == 0)
        return 0;

    /* ----------------------------------------------------------------
     * ANCHOR: feed the PoC bytes to the API exactly as the reference
     * harness does -- open from a file, then re-serialize.  This is the
     * byte-to-API mapping the recorded PoC was shaped for.
     * ---------------------------------------------------------------- */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");

    if (hProfile) {
        /* ------------------------------------------------------------
         * NEW ROUTE (H5): drive the SAME parsed profile state through
         * cmsSaveProfileToMem -- an alternate public entry into
         * cmsSaveProfileToIOhandler -> SaveTags -> ... -> WriteSeqID ->
         * SaveDescription, without touching the filesystem.
         *
         * This re-serializes the ProfileSequenceId tag whose per-record
         * Description MLU may be missing/corrupt while the count field
         * is honoured, reaching SaveDescription along a path the
         * file/stream wrappers do not share.
         * ------------------------------------------------------------ */
        cmsUInt32Number BytesNeeded = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &BytesNeeded) &&
            BytesNeeded > 0 && BytesNeeded < (64u * 1024u * 1024u)) {
            void *mem = malloc(BytesNeeded);
            if (mem) {
                cmsUInt32Number n = BytesNeeded;
                /* Second pass actually walks SaveTags again and invokes
                   every Write handler, including WriteSeqID -> SaveDescription. */
                cmsSaveProfileToMem(hProfile, mem, &n);
                free(mem);
            }
        }

        /* Re-open the same bytes as a fresh handle via the in-memory
           open path, exercising a second parse->save round and giving
           the fuzzer another route to mutate towards. */
        cmsHPROFILE hMem = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
        if (hMem) {
            cmsUInt32Number mb = 0;
            if (cmsSaveProfileToMem(hMem, NULL, &mb) &&
                mb > 0 && mb < (64u * 1024u * 1024u)) {
                void *m2 = malloc(mb);
                if (m2) {
                    cmsUInt32Number n2 = mb;
                    cmsSaveProfileToMem(hMem, m2, &n2);
                    free(m2);
                }
            }
            cmsCloseProfile(hMem);
        }

        /* ------------------------------------------------------------
         * Finally, reproduce the reference harness's own anchored call
         * last, so on the FIXED build the whole new route above runs
         * first and the fuzzer can explore from there.
         * ------------------------------------------------------------ */
        cmsSaveProfileToFile(hProfile, "random.icc");

        cmsCloseProfile(hProfile);
    }

    unlink(filename);
    return 0;
}