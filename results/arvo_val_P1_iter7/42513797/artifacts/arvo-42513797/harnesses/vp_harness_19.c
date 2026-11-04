#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* Candidate tag signatures to pull in as RAW so SaveTags takes the
 * TagSaveAsRaw[i] branch -> io->Write(io, TagSizes[i], Data).
 * The root cause (H5): TagSizes[i] is trusted from the parsed file and
 * may exceed the actual Data buffer, producing an over-read during save. */
static const cmsTagSignature kTags[] = {
    cmsSigProfileSequenceIdTag,
    cmsSigProfileSequenceDescTag,
    cmsSigAToB0Tag,
    cmsSigAToB1Tag,
    cmsSigBToA0Tag,
    cmsSigGamutTag,
    cmsSigProfileDescriptionTag,
    cmsSigCopyrightTag,
    cmsSigRedColorantTag,
    cmsSigGreenColorantTag,
    cmsSigBlueColorantTag,
    cmsSigMediaWhitePointTag,
    cmsSigDToB0Tag,
    cmsSigBToD0Tag,
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128)
        return 0;

    /* Anchor: hand the raw bytes straight to the in-memory profile parser,
     * exactly as the reference harness feeds bytes to cmsOpenProfileFrom*.
     * The recorded PoC is a parseable ICC container (acsp magic etc.),
     * so passing (data,size) verbatim keeps it a valid seed. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* ---- NEW ROUTE: force the RAW-save path (H5) ----
     * cmsReadRawTag with a buffer causes the tag to be cooked as RAW in
     * memory (TagSaveAsRaw set, TagSizes recorded from the file). If the
     * file's recorded tag size is larger than the actual stored bytes, the
     * subsequent save over-reads the Data buffer in SaveTags. */
    for (size_t i = 0; i < sizeof(kTags) / sizeof(kTags[0]); i++) {
        cmsTagSignature sig = kTags[i];

        /* Query size first (does not cook). */
        cmsUInt32Number needed = cmsReadRawTag(hProfile, sig, NULL, 0);
        if (needed == 0)
            continue;

        /* Read into a modest buffer so the tag is marked SaveAsRaw.
         * We intentionally do NOT size the buffer to 'needed' in all cases:
         * cmsReadRawTag copies min(needed, BufferSize) but the stored
         * TagSizes[i] reflects the file's claimed size, so the save path
         * trusts that value. Use a small fixed buffer to keep it fast. */
        unsigned char tmp[64];
        cmsReadRawTag(hProfile, sig, tmp, (cmsUInt32Number)sizeof(tmp));
    }

    /* Also read one tag as a cooked (non-raw) object to diversify the mix
     * of RAW vs cooked tags that SaveTags must serialize in one pass. */
    cmsReadTag(hProfile, cmsSigAToB0Tag);

    /* ---- Drive the save through cmsSaveProfileToStream (not yet exercised) ----
     * OWNERSHIP CONTRACT: cmsSaveProfileToStream wraps the FILE* in an
     * iohandler whose cmsCloseIOhandler calls fclose on it. Therefore the
     * harness must NOT fclose() the stream itself. We open it, hand it over,
     * and let lcms own and close it. */
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/lcms_h5.%d.icc", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (fp) {
        /* lcms takes ownership of fp inside the save path and closes it. */
        cmsSaveProfileToStream(hProfile, fp);
        /* Do NOT fclose(fp) here: that would double-close. */
        unlink(filename);
    }

    cmsCloseProfile(hProfile);
    return 0;
}