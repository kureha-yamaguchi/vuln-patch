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

    /* Write the fuzz bytes verbatim to a file, exactly as the reference
       harness does (same byte-to-API mapping; the PoC is a valid seed). */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    /* --- Route 1 (NEW): H4 raw-copy path in SaveTags -------------------
       Open the disk-based profile and immediately save it WITHOUT reading
       or modifying any tag. Because TagPtrs[i] stays NULL and FileOrig has
       a non-NULL IOhandler, SaveTags takes the blind-copy branch, which
       trusts FileOrig->TagSizes[i] / TagOffsets[i] from the parsed file and
       seeks/reads TagSize bytes from the source handler. An oversized size
       or out-of-range offset over-reads the source IOhandler during save.
       This exercises cmsSaveProfileToFile, which no accepted harness has
       reached, through the unmodified-tag raw-copy path. */
    {
        cmsHPROFILE hRaw = cmsOpenProfileFromFile(filename, "r");
        if (hRaw) {
            char outRaw[256];
            sprintf(outRaw, "/tmp/libfuzzer.%d.raw.icc", (int)getpid());
            /* Save WITHOUT touching any tag -> blind-copy path. */
            cmsSaveProfileToFile(hRaw, outRaw);
            cmsCloseProfile(hRaw);
            unlink(outRaw);
        }
    }

    /* --- Route 2 (ANCHOR): type-confusion save path -------------------
       Reopen fresh, read a tag so it gets cooked (populating TagPtrs),
       then save via cmsSaveProfileToFile. This mirrors the reference
       harness's read-then-save sequence that the PoC was shaped for, but
       funnels it through cmsSaveProfileToFile (not ToStream/ToMem), so the
       recorded crash can still reproduce along this route. */
    {
        cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
        if (hProfile) {
            char tagBuffer[4];

            /* Match the reference harness tag accesses that cook tags and
               set up the aliased/cached-tag state. */
            cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
            cmsReadRawTag(hProfile, cmsSigGreenColorantTag, NULL, 0);
            cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);

            /* Cook a tag (takes the cached-object path when aliased). */
            cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
            cmsReadTag(hProfile, cmsSigGamutTag);
            cmsReadTag(hProfile, cmsSigAToB0Tag);

            char outCooked[256];
            sprintf(outCooked, "/tmp/libfuzzer.%d.cooked.icc", (int)getpid());
            cmsSaveProfileToFile(hProfile, outCooked);
            unlink(outCooked);

            cmsCloseProfile(hProfile);
        }
    }

    unlink(filename);
    return 0;
}