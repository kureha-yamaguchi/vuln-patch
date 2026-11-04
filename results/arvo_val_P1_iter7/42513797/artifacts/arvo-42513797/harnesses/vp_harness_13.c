#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * H4 route into SaveTags: drive the recorded PoC through the public API using
 * the SAME byte-to-API mapping as the reference harness (raw bytes -> file ->
 * cmsOpenProfileFromFile(..,"r")).  The reference harness reaches the crash by
 * reading a cooked tag (cmsReadTag) and then saving.  This harness reaches the
 * same region through the OTHER branch of SaveTags: the blind raw-copy path
 * (TagPtrs[i]==NULL, FileOrig->IOhandler!=NULL), which trusts
 * FileOrig->TagSizes[i]/TagOffsets[i] from the parsed file.
 *
 * To exercise H4 we must save the profile WITHOUT first reading the tag, so the
 * in-memory TagPtrs stays NULL and SaveTags takes the raw-copy branch which
 * mallocs TagSize and reads from the source IOhandler at TagOffset.  An
 * oversized TagSize / out-of-range TagOffset is the sibling of the PoC's
 * over-read.
 *
 * We still keep the reference mapping for the anchor: the first save call here
 * saves immediately (no prior read), then we also perform the reference's
 * read-then-save pattern so the recorded PoC still reaches its own crash site
 * on the vulnerable build.
 *
 * New project functions used (not in the accepted-harness list):
 *   cmsSaveProfileToFile, cmsSaveProfileToStream, cmsGetTagCount, cmsGetTagSignature
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    /* ---- Route 1 (H4): save WITHOUT reading any tag first ----
     * Open a fresh disk-based profile so FileOrig->IOhandler != NULL.
     * Do NOT touch tags -> TagPtrs stay NULL -> SaveTags raw-copy branch.
     * The oversized/out-of-range TagSize/TagOffset fields come straight from
     * the fuzzed file, so the fuzzer owns them. */
    cmsHPROFILE hRaw = cmsOpenProfileFromFile(filename, "r");
    if (hRaw) {
        char out1[256];
        sprintf(out1, "/tmp/libfuzzer.%d.raw.icc", (int)getpid());

        /* Save immediately: blind raw-copy of every unmodified tag. */
        cmsSaveProfileToFile(hRaw, out1);

        /* Also exercise the stream save path (cmsSaveProfileToStream ->
         * cmsSaveProfileToIOhandler -> SaveTags) on the same unread state. */
        FILE *sfp = fopen(out1, "wb");
        if (sfp) {
            cmsSaveProfileToStream(hRaw, sfp);
            fclose(sfp);
        }

        cmsCloseProfile(hRaw);
        unlink(out1);
    }

    /* ---- Route 2 (anchor): reference read-then-save pattern ----
     * Keeps the recorded PoC's byte-to-API mapping so it still reaches the
     * original WriteSeqID crash site on the vulnerable build. We cook a tag
     * first (so TagPtrs[n] is set / cached), then save. */
    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (hProfile) {
        char tagBuffer[4];

        cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
        cmsReadRawTag(hProfile, cmsSigGreenColorantTag, NULL, 0);
        cmsReadRawTag(hProfile, cmsSigGreenColorantTag, tagBuffer, 4);
        cmsReadTag(hProfile, cmsSigGamutTag);

        /* Walk every tag and cook it, maximizing the chance the aliased/cached
         * path is taken for some signature before the save. */
        cmsUInt32Number tc = cmsGetTagCount(hProfile);
        if (tc > 64) tc = 64;
        for (cmsUInt32Number i = 0; i < tc; i++) {
            cmsTagSignature sig = cmsGetTagSignature(hProfile, i);
            if (sig != (cmsTagSignature)0)
                cmsReadTag(hProfile, sig);
        }

        char out2[256];
        sprintf(out2, "/tmp/libfuzzer.%d.cook.icc", (int)getpid());
        cmsSaveProfileToFile(hProfile, out2);
        unlink(out2);

        cmsCloseProfile(hProfile);
    }

    unlink(filename);
    return 0;
}