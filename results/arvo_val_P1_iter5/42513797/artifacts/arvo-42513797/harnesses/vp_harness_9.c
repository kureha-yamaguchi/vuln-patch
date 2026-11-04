#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* H5: drive the recorded PoC straight into cmsOpenProfileFromMem the same way
 * the reference harness does (raw bytes, no re-encoding, no length prefix), so
 * the read-time LUT8 / sequence parse sets up the in-memory structures whose
 * trusted counts the writers later walk.  Then open NEW routes into the save
 * region that no accepted harness uses: cmsSaveProfileToMem (two-pass, size
 * query then real write) and cmsSaveProfileToStream, instead of the
 * already-covered cmsSaveProfileToFile / cmsSaveProfileToMem-as-anchor path.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Anchor: exact byte-to-API mapping of the reference harness.
     * The reference wrote the raw bytes to a file and opened with
     * cmsOpenProfileFromFile; cmsOpenProfileFromMem(data,size) parses the
     * identical byte stream, so the recorded PoC remains a valid seed. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Exercise read-side tag parsing a bit (keeps the LUT8/sequence structures
     * realised) without re-finding the file-based route. */
    char tagBuffer[4];
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, sizeof(tagBuffer));
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigAToB0Tag);
    cmsReadTag(hProfile, cmsSigBToA0Tag);

    /* NEW ROUTE #1: cmsSaveProfileToMem.
     * First pass with MemPtr == NULL queries the needed size (this already
     * runs the full two-pass SaveTags offset computation internally, driving
     * WritePositionTable / WriteSeqID with the trusted parsed counts).  Then
     * allocate and do the real write pass. */
    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded > 0) {
        void *mem = malloc(bytesNeeded);
        if (mem) {
            cmsSaveProfileToMem(hProfile, mem, &bytesNeeded);
            free(mem);
        }
    }

    /* NEW ROUTE #2: cmsSaveProfileToStream (not exercised by prior harnesses).
     * Route the same in-memory profile through the FILE* stream save path,
     * which funnels into cmsSaveProfileToIOhandler -> SaveTags via a distinct
     * public entry point. */
    FILE *devnull = fopen("/dev/null", "wb");
    if (devnull) {
        cmsSaveProfileToStream(hProfile, devnull);
        fclose(devnull);
    }

    cmsCloseProfile(hProfile);
    return 0;
}