#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * H3: Type_MPEcurve_Write sibling of the ProfileSequenceId overflow.
 *
 * Route: parse an ICC profile from memory (cmsOpenProfileFromMem) and then
 * re-serialize it via cmsSaveProfileToStream -- a public save entry point that
 * none of the earlier harnesses exercise (they used cmsSaveProfileToFile and
 * cmsSaveProfileToMem). cmsSaveProfileToStream -> cmsSaveProfileToIOhandler ->
 * SaveTags will walk every tag and, for a multiProcessElements tag ('mpet')
 * carrying a curve element, dispatch Type_MPEcurve_Write -> WritePositionTable.
 *
 * The same unchecked "stored count vs. allocated array" assumption that bites
 * WriteSeqID can bite the MPE curve writer here. We let libFuzzer mutate the
 * raw profile bytes (anchored by the recorded PoC seed) so the count fields and
 * tag contents are owned by the fuzzer, and we drive the whole profile through
 * the save path via a fresh route.
 *
 * We give the mutations the entire input as the ICC profile body -- same
 * bytes-to-API mapping as the reference harness (raw file bytes opened as a
 * profile), just through the in-memory open and the stream save.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    if (!g_init) {
        /* Keep errors quiet; library self-initialises on first use. */
        cmsSetLogErrorHandler(NULL);
        g_init = 1;
    }

    /* Open directly from memory -- avoids temp files, same byte mapping. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /*
     * Touch a tag read so that tag structures get materialised in memory
     * (forces the cooked re-serialization path in SaveTags rather than a raw
     * block copy for the tags we can reach). Reading an unrelated tag is cheap
     * and harmless if absent.
     */
    cmsReadTag(hProfile, cmsSigAToB0Tag);
    cmsReadTag(hProfile, cmsSigDToB0Tag);
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

    /*
     * New route: save through a FILE* stream via cmsSaveProfileToStream.
     * Use an in-memory stream (tmpfile) so no persistent filesystem artifacts
     * remain and per-input work stays fast.
     */
    FILE *fp = tmpfile();
    if (fp) {
        cmsSaveProfileToStream(hProfile, fp);
        fclose(fp);
    }

    cmsCloseProfile(hProfile);
    return 0;
}