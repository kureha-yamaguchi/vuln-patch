#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* H5: SaveDescription route.
 *
 * Anchor: keep the reference harness byte-to-API mapping exactly.
 *   - write (data,size) to a temp file verbatim
 *   - cmsOpenProfileFromFile(file, "r")
 *   - cmsSaveProfileToFile(hProfile, out)  <-- reproduces the known route
 *
 * Explore: BEFORE the anchored save-to-file, drive the SAME parsed profile
 * through cmsSaveProfileToMem (a public entry into cmsSaveProfileToIOhandler ->
 * SaveTags -> Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID
 * -> SaveDescription that no accepted harness reaches). This opens a distinct
 * in-memory route into the region and lets the fuzzer explore it on the fixed
 * build where the crash is gone.
 */

static void silent_log(cmsContext id, cmsUInt32Number code, const char *txt) {
    (void)id; (void)code; (void)txt;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        cmsSetLogErrorHandler(silent_log);
        inited = 1;
    }

    if (size == 0)
        return 0;

    /* Write bytes verbatim to a temp file, exactly as the reference harness. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (hProfile) {

        /* New route: serialize to memory. This walks SaveTags and every
         * Write handler (including WriteSeqID -> SaveDescription) through
         * cmsSaveProfileToMem, a public entry not on the anchored file path.
         * Query size first, then actually serialize into an owned buffer. */
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {
            void *mem = malloc(needed);
            if (mem) {
                cmsUInt32Number n = needed;
                /* This is the in-memory re-serialization path into the region. */
                cmsSaveProfileToMem(hProfile, mem, &n);
                free(mem);
            }
        }

        /* Anchor: reproduce the recorded crash route exactly. */
        cmsSaveProfileToFile(hProfile, "random.icc");

        cmsCloseProfile(hProfile);
    }

    unlink(filename);
    return 0;
}