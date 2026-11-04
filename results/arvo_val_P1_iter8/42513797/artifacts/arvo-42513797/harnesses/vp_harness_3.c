#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* H2: WritePositionTable — reached via the open-then-save route.
 *
 * The reference harness maps the raw (data,size) bytes directly into an ICC
 * profile parsed by cmsOpenProfileFrom*.  We keep that exact mapping (no prefix
 * consumed, no re-encoding) so the recorded PoC remains a valid seed, then drive
 * the parsed profile into the save path that re-serializes the tags, which is
 * where WritePositionTable loops i<Count over a possibly-short array.
 *
 * We take the most direct in-memory route: cmsSaveProfileToMem (no temp files,
 * no FILE* ownership issues).  cmsSaveProfileToFile reproduces the PoC's own
 * site; the in-memory save walks the identical SaveTags -> WritePositionTable
 * call graph without touching the filesystem.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Same byte-to-API mapping as the reference harness: the raw bytes ARE the
     * ICC profile.  Use the in-memory open so no temp file is needed. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch a tag read first, mirroring the reference harness's exercise of the
     * parsed state (keeps the same parsed structures live before save). */
    {
        char tagBuffer[4];
        cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
        cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    }

    /* Drive the save/re-serialize path into SaveTags -> WritePositionTable.
     * First query the needed size, then actually serialize into a buffer.
     * The library owns nothing of our buffer here; cmsSaveProfileToMem writes
     * into memory we provide, so there is no ownership/double-free hazard. */
    {
        cmsUInt32Number bytesNeeded = 0;

        /* Pass #1: compute size. This itself runs SaveTags (offset pass) and
         * can reach WritePositionTable. */
        if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) &&
            bytesNeeded > 0 && bytesNeeded < (64u * 1024u * 1024u)) {

            void *mem = malloc(bytesNeeded);
            if (mem) {
                cmsUInt32Number avail = bytesNeeded;
                /* Pass #2: actually serialize — second SaveTags pass. */
                cmsSaveProfileToMem(hProfile, mem, &avail);
                free(mem);
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}