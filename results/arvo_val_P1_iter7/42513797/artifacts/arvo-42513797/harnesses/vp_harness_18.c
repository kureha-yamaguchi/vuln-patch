#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/* A spread of tag signatures to probe the raw-tag save path (H5):
   cmsReadRawTag sets TagSaveAsRaw[i] and records TagSizes[i]; SaveTags
   then does io->Write(io, TagSizes[i], Data). A TagSize larger than the
   Data buffer (or inconsistent with the aliased/cooked object) over-reads. */
static const cmsTagSignature kTags[] = {
    cmsSigProfileSequenceIdTag,
    cmsSigProfileSequenceDescTag,
    cmsSigAToB0Tag,
    cmsSigAToB1Tag,
    cmsSigAToB2Tag,
    cmsSigBToA0Tag,
    cmsSigDToB0Tag,
    cmsSigBToD0Tag,
    cmsSigGamutTag,
    cmsSigProfileDescriptionTag,
    cmsSigCopyrightTag,
    cmsSigRedColorantTag,
    cmsSigGreenColorantTag,
    cmsSigBlueColorantTag,
    cmsSigMediaWhitePointTag,
    cmsSigNamedColor2Tag
};
#define NTAGS (sizeof(kTags)/sizeof(kTags[0]))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    /* Open the fuzzed bytes directly as an ICC profile in memory — same
       bytes-to-API mapping as the reference harness (no re-encoding). The
       seed PoC carries the 'acsp' magic and a tag directory with aliasing /
       oversized entries; we just feed it through. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* ---- Route into SaveTags' raw-tag branch (H5) ----
       cmsReadRawTag(h, sig, NULL, 0) queries the size; a subsequent
       cmsReadRawTag with a buffer causes the tag to be cooked as RAW and
       marks TagSaveAsRaw[i]. We deliberately do NOT clamp/verify the sizes:
       the fuzzer owns the directory size field, so TagSizes[i] may exceed
       the real backing bytes. */
    unsigned char smallbuf[64];
    for (size_t t = 0; t < NTAGS; t++) {
        cmsUInt32Number need = cmsReadRawTag(hProfile, kTags[t], NULL, 0);
        if (need == 0)
            continue;
        /* Read into a deliberately small-ish buffer to force the raw cook
           path; the recorded TagSizes[i] is what SaveTags later trusts. */
        cmsReadRawTag(hProfile, kTags[t], smallbuf, sizeof(smallbuf));
    }

    /* Also exercise the cooked-tag path on the target psid tag so the
       type-confusion-on-save scenario (shared with the PoC) remains live
       for inputs where the raw path is not taken. Only the first found
       target is cooked to keep per-input work small. */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

    /* ---- NEW ROUTE: cmsSaveProfileToStream (not yet exercised) ----
       This drives cmsSaveProfileToIOhandler -> SaveTags with a real FILE*
       based iohandler. lcms wraps the FILE* but does NOT fclose it; we own
       the stream and close it exactly once ourselves. */
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/cmsh5.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (fp) {
        /* cmsSaveProfileToStream writes to the stream but leaves ownership
           with the caller. We never pass fp to any close/free API; we only
           fclose() it here. No double-free possible. */
        cmsSaveProfileToStream(hProfile, fp);
        fclose(fp);
        unlink(filename);
    }

    /* Second save entry point through memory, to also exercise the two-pass
       NULL-then-mem SaveTags flow for the same cooked/raw state. First query
       the needed size (NULL buffer), then save into an allocated buffer. */
    {
        cmsUInt32Number bytesNeeded = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded > 0) {
            void *mem = malloc(bytesNeeded);
            if (mem) {
                cmsSaveProfileToMem(hProfile, mem, &bytesNeeded);
                free(mem);
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}