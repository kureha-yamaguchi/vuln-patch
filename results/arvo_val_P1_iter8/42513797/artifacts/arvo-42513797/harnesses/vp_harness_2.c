#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* H2: WritePositionTable — reached via the same open-then-save route.
 * The PoC is a full ICC profile; the reference harness writes the fuzz
 * bytes verbatim to a file, opens it, then saves it. The inflated
 * position-table / sequence count field lives inside the profile's tag
 * data, so we must preserve that exact byte-to-API mapping (raw bytes
 * -> cmsOpenProfileFromFile) and then drive the save path(s) that walk
 * WritePositionTable's loop against the short underlying array.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Same byte-to-API mapping as the reference harness: the raw fuzz
     * bytes ARE the ICC profile. No prefix consumed, no re-encoding. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (hProfile) {

        /* Touch some tags to force parsing/materialisation of tag data
         * (so the stored structures with their count fields exist). */
        cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
        cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
        cmsReadTag(hProfile, cmsSigDToB0Tag);
        cmsReadTag(hProfile, cmsSigAToB0Tag);

        /* Exploration route A: in-memory save path (cmsSaveProfileToMem
         * -> cmsSaveProfileToIOhandler -> SaveTags -> ...Write ->
         * WritePositionTable). This is the sibling entry that the file
         * wrapper's hardening may not cover, and it avoids filesystem
         * churn. First query the size, then actually serialise. */
        cmsUInt32Number bytesNeeded = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) &&
            bytesNeeded > 0 && bytesNeeded < (64u * 1024u * 1024u)) {
            void *mem = malloc(bytesNeeded);
            if (mem) {
                /* This walk re-serialises every tag, driving the
                 * WritePositionTable loop bound from the stored count
                 * fields against the actually-allocated arrays. */
                cmsSaveProfileToMem(hProfile, mem, &bytesNeeded);
                free(mem);
            }
        }

        /* Exploration route B: the file save path, mirroring the
         * reference harness (keeps the PoC anchored on its original
         * crash route as well). */
        char outname[256];
        sprintf(outname, "/tmp/libfuzzer.%d.out.icc", (int)getpid());
        cmsSaveProfileToFile(hProfile, outname);
        unlink(outname);

        /* Exploration route C: the stream save path, a third distinct
         * public caller of cmsSaveProfileToIOhandler. */
        char streamname[256];
        sprintf(streamname, "/tmp/libfuzzer.%d.stream.icc", (int)getpid());
        FILE *sfp = fopen(streamname, "wb");
        if (sfp) {
            cmsSaveProfileToStream(hProfile, sfp);
            fclose(sfp);
            unlink(streamname);
        }

        cmsCloseProfile(hProfile);
    }

    unlink(filename);
    return 0;
}