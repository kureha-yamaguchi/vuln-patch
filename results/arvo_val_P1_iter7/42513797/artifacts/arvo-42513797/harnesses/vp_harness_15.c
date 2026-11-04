#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* H-variant: open from memory (disk/mem-based -> FileOrig->IOhandler != NULL),
 * drive the PoC bytes through the SAME read-then-save pattern the reference
 * harness uses (so the aliased tag is cooked into TagPtrs and the type-confused
 * pipeline is written on save), but reach the write path through NEW public
 * entry points not yet exercised: cmsSaveProfileToFile and cmsSaveProfileToStream.
 */

static void exercise(cmsHPROFILE hProfile)
{
    if (!hProfile) return;

    char tagBuffer[16];

    /* Same byte-to-API sequence as the reference harness: read raw and cooked
     * tags so the aliased pipeline (type-confused under cmsSigGamutTag) is
     * cooked into TagPtrs, making the write path dereference a cmsSEQ that is
     * really a cmsPipeline. */
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, NULL, 0);
    cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
    cmsReadTag(hProfile, cmsSigGamutTag);

    /* NEW ROUTE #1: save via cmsSaveProfileToStream (not exercised by any
     * accepted harness). We open the stream ourselves; because
     * cmsSaveProfileToStream wraps the FILE* and does NOT fclose it (only
     * cmsCloseIOhandler closes IO handlers it allocated for file-handler open,
     * stream handler leaves the FILE to caller), we own the FILE and must
     * close it exactly once after returning. */
    {
        char streamName[256];
        snprintf(streamName, sizeof(streamName),
                 "/tmp/libfuzzer_stream.%d.icc", (int)getpid());
        FILE *sfp = fopen(streamName, "wb");
        if (sfp) {
            cmsSaveProfileToStream(hProfile, sfp);
            /* The stream IO handler created by cmsSaveProfileToStream does not
             * take ownership of the FILE*, so we close it exactly once here. */
            fclose(sfp);
            unlink(streamName);
        }
    }

    /* NEW ROUTE #2: save via cmsSaveProfileToFile (not exercised by any
     * accepted harness). This drives cmsSaveProfileToIOhandler -> SaveTags
     * through the file entry point. The library owns and closes this handler. */
    {
        char outName[256];
        snprintf(outName, sizeof(outName),
                 "/tmp/libfuzzer_out.%d.icc", (int)getpid());
        cmsSaveProfileToFile(hProfile, outName);
        unlink(outName);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* Keep the reference harness's byte-to-API mapping for the PoC: feed the
     * whole (data, size) buffer to the profile open API with no prefix, no
     * re-encoding, no length field. Use the in-memory open so the resulting
     * profile is backed by an IOhandler (FileOrig->IOhandler != NULL), which
     * is required for the raw-copy branch in SaveTags and matches the normal
     * disk-based open the reference harness performs. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);

    if (hProfile) {
        exercise(hProfile);
        cmsCloseProfile(hProfile);
    }

    /* Also exercise the file-open route exactly like the reference harness,
     * so the PoC bytes reach cmsOpenProfileFromFile -> cmsReadTag -> save in
     * precisely the shape they were recorded against, guaranteeing the anchor
     * is hit on the vulnerable build. */
    {
        char filename[256];
        snprintf(filename, sizeof(filename),
                 "/tmp/libfuzzer.%d.icc", (int)getpid());
        FILE *fp = fopen(filename, "wb");
        if (fp) {
            fwrite(data, 1, size, fp);
            fclose(fp);

            cmsHPROFILE hFile = cmsOpenProfileFromFile(filename, "r");
            if (hFile) {
                exercise(hFile);
                cmsCloseProfile(hFile);
            }
            unlink(filename);
        }
    }

    return 0;
}