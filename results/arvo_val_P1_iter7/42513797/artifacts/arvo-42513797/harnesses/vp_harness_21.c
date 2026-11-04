#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* H5: SaveTags raw-tag save path.
 *
 * Route into the region: open the fuzzed ICC profile directly from memory
 * (same byte-to-API mapping as the reference harness, which just hands the
 * raw file bytes to the parser), then force one or more tags into the
 * "save as raw" state via cmsReadRawTag.  When the profile is subsequently
 * saved, SaveTags takes the TagSaveAsRaw[i] branch and writes
 * Icc->TagSizes[i] bytes straight out of the cooked Data buffer -- a size
 * field it trusts from the parsed file.  An oversized TagSize over-reads.
 *
 * The anchored crash (WriteSeqID via the cooked/aliased tag) is still
 * reachable through the normal cmsReadTag + save path, which we also drive,
 * so the PoC seed continues to trigger the known fault; the NEW route here
 * is cmsReadRawTag -> cmsSaveProfileToMem (raw-tag save branch) which no
 * prior harness exercised in combination, plus a size oracle.
 *
 * All saving is done in-memory (cmsSaveProfileToMem) so there is no FILE
 * ownership to mishandle.
 */

static const cmsTagSignature kTags[] = {
    cmsSigProfileSequenceIdTag,
    cmsSigGamutTag,
    cmsSigAToB0Tag,
    cmsSigAToB1Tag,
    cmsSigBToA0Tag,
    cmsSigProfileDescriptionTag,
    cmsSigCopyrightTag,
    cmsSigGreenColorantTag,
    cmsSigRedColorantTag,
    cmsSigBlueColorantTag,
    cmsSigMediaWhitePointTag,
    cmsSigDToB0Tag,
    cmsSigBToD0Tag,
};
#define NTAGS (sizeof(kTags) / sizeof(kTags[0]))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Feed the raw bytes to the parser exactly as the reference harness
       does (it writes data verbatim and reopens it). */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* First byte selects which tag we try to read as RAW first, so the
       fuzzer can steer which tag enters the TagSaveAsRaw branch. */
    unsigned pick = data[0] % NTAGS;

    /* --- NEW ROUTE: force a tag into the raw-save state. --- */
    for (unsigned k = 0; k < NTAGS; k++) {
        cmsTagSignature sig = kTags[(pick + k) % NTAGS];

        /* Query the raw size. */
        cmsUInt32Number rawSize = cmsReadRawTag(hProfile, sig, NULL, 0);
        if (rawSize == 0)
            continue;

        /* Read the tag as RAW into a buffer; this sets TagSaveAsRaw[i]
           and TagSizes[i] so SaveTags takes the raw copy branch. */
        if (rawSize > (16u * 1024u * 1024u))
            continue; /* avoid giant allocations in the harness itself */

        void *buf = malloc(rawSize);
        if (!buf)
            continue;

        cmsUInt32Number got = cmsReadRawTag(hProfile, sig, buf, rawSize);

        /* Oracle: a second query of the same raw size must agree with the
           first.  cmsReadRawTag(NULL,0) returns the stored TagSize; if the
           library's bookkeeping lets the reported size diverge from the
           bytes it actually produces, SaveTags will over-read that buffer
           later.  Any correct implementation reports a stable size. */
        cmsUInt32Number rawSize2 = cmsReadRawTag(hProfile, sig, NULL, 0);
        if (rawSize2 != 0 && rawSize2 != rawSize) {
            fprintf(stderr,
                    "[oracle:rawsize] raw tag size changed across queries: "
                    "%u != %u\n", rawSize, rawSize2);
            free(buf);
            cmsCloseProfile(hProfile);
            abort();
        }
        (void)got;
        free(buf);
        break; /* one raw tag is enough to arm the branch */
    }

    /* Also drive the cooked read path for the anchored tag so the recorded
       PoC still reaches the aliased-pipeline / WriteSeqID crash. */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigGamutTag);

    /* --- Save in-memory: runs SaveTags twice (sizing pass + real pass),
       exercising both the raw-save branch and the cooked writers. --- */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed)) {
        if (needed > 0 && needed < (64u * 1024u * 1024u)) {
            void *out = malloc(needed);
            if (out) {
                cmsSaveProfileToMem(hProfile, out, &needed);
                free(out);
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}