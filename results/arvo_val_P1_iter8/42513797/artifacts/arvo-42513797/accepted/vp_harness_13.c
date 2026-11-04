#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* H4: Type_LUT8_Read route.
 *
 * Anchor: feed the fuzz bytes verbatim to cmsOpenProfileFromMem exactly the
 * way the reference harness feeds them to cmsOpenProfileFromFile (no prefix,
 * no re-encoding). The recorded PoC remains a valid seed.
 *
 * Exploration (new route into the region):
 *   1. cmsGetProfileVersion            -- not exercised by prior harnesses
 *   2. cmsReadTag on LUT8 / sequence / MPE tags -- forces the read handlers
 *      (incl. Type_LUT8_Read via cmsPipelineAlloc) to materialise the in-memory
 *      structures whose stored counts may diverge from their allocations.
 *   3. cmsSaveProfileToStream via open_memstream -- a save entry point that NO
 *      accepted harness reaches; the library owns and closes that FILE through
 *      its own IOhandler, so the harness never fcloses it (avoids the prior
 *      double-free). This drives SaveTags -> Write handlers -> the crash region.
 *
 * The controlling size/count fields live inside the profile's own tag data,
 * which is entirely owned by the fuzzer (the whole input is the profile).
 */

static int g_init = 0;

static void quiet_handler(cmsContext id, cmsUInt32Number code, const char* text)
{
    (void)id; (void)code; (void)text;
}

/* A spread of tags that exercise LUT8/MPE/sequence read handlers if present. */
static const cmsTagSignature kProbeTags[] = {
    cmsSigAToB0Tag,
    cmsSigAToB1Tag,
    cmsSigAToB2Tag,
    cmsSigBToA0Tag,
    cmsSigBToA1Tag,
    cmsSigBToA2Tag,
    cmsSigDToB0Tag,
    cmsSigBToD0Tag,
    cmsSigProfileSequenceIdTag,
    cmsSigProfileSequenceDescTag,
    cmsSigGamutTag,
    cmsSigPreview0Tag
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    if (!g_init) {
        cmsSetLogErrorHandler(quiet_handler);
        g_init = 1;
    }

    /* Anchor: identical byte-to-API mapping as the reference harness,
       just via the in-memory open instead of the file open. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* New route step 1: version query (depth-1 region fn, not yet exercised). */
    (void)cmsGetProfileVersion(hProfile);

    /* New route step 2: force the read-side tag handlers to run, including
       Type_LUT8_Read (allocates the pipeline that the crash buffer came from).
       These build the in-memory structures later re-serialized on save. */
    for (size_t i = 0; i < sizeof(kProbeTags) / sizeof(kProbeTags[0]); i++) {
        (void)cmsReadTag(hProfile, kProbeTags[i]);
    }

    /* New route step 3: save through cmsSaveProfileToStream (an entry point no
       accepted harness reaches). Use an in-memory stream so the library owns
       and closes it via its own IOhandler -- the harness must NOT fclose it. */
    {
        char   *buf = NULL;
        size_t  buflen = 0;
        FILE   *ms = open_memstream(&buf, &buflen);
        if (ms) {
            /* On success or failure the library's FileClose (cmsCloseIOhandler)
               fcloses the stream for us. We never touch ms again. */
            (void)cmsSaveProfileToStream(hProfile, ms);
            free(buf);  /* open_memstream buffer is ours to free after close. */
        }
    }

    /* Also cover the in-memory save path as a secondary serialization route;
       this is self-contained and frees nothing the library owns. */
    {
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 &&
            needed < (64u * 1024u * 1024u)) {
            void *mem = malloc(needed);
            if (mem) {
                (void)cmsSaveProfileToMem(hProfile, mem, &needed);
                free(mem);
            }
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}