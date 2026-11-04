#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the reference harness's byte-to-API mapping: write the fuzz bytes
       verbatim to a file and open the profile from that file. The PoC was
       shaped for exactly this flow. */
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
        char tagBuffer[4];

        /* Same cooking sequence as the reference harness: raw + cooked reads
           that cause the aliased LUT8 pipeline to be loaded and cached under
           the requesting tag signature. */
        cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
        cmsReadRawTag(hProfile, cmsSigGreenColorantTag, NULL, 0);
        cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);

        /* This read cooks the (possibly aliased / type-confused) object. */
        cmsReadTag(hProfile, cmsSigGamutTag);

        /* --- H2 EXPLORATION: drive the same cooked state through the
           memory save route instead of cmsSaveProfileToFile. ---
           cmsSaveProfileToMem runs SaveTags twice (sizing pass with a NULL
           handler, then the real memory handler), exercising the same
           un-hardened write path through a different top-level entry point. */

        /* First call: query the required size. */
        cmsUInt32Number bytesNeeded = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded)) {
            if (bytesNeeded > 0 && bytesNeeded < (cmsUInt32Number)(64u * 1024u * 1024u)) {
                void *mem = malloc(bytesNeeded);
                if (mem) {
                    cmsUInt32Number n = bytesNeeded;
                    /* Second call: actually serialise into the buffer. This
                       runs SaveTags against a real memory IOhandler, hitting
                       Type_ProfileSequenceId_Write -> WritePositionTable ->
                       WriteSeqID with the type-confused object. */
                    cmsSaveProfileToMem(hProfile, mem, &n);
                    free(mem);
                }
            }
        }

        cmsCloseProfile(hProfile);
    }

    unlink(filename);

    return 0;
}