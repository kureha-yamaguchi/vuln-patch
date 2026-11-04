#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/* H3 route: drive an in-memory ICC profile through cmsSaveProfileToStream,
 * a public save entry point NOT exercised by any accepted harness, so that
 * re-serialization reaches SaveTags -> Type_MPEcurve_Write / Type_...Write ->
 * WritePositionTable with counts read from the profile. The mpet (multi
 * processing elements) tag carried by the profile exercises the MPE curve
 * write path whose per-element array count is trusted against the allocated
 * array, the same root cause as the ProfileSequenceId crash.
 *
 * Ownership note: cmsSaveProfileToStream wraps the passed FILE* in an IO
 * handler whose FileClose calls fclose() when cmsCloseIOhandler runs inside
 * cmsSaveProfileToIOhandler. Therefore the harness must NOT fclose() that
 * stream itself; doing so caused a spurious double-free previously.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128)
        return 0;

    /* Open the profile directly from memory. The fuzzer's whole byte range
     * maps 1:1 to the profile image (same mapping the reference harness uses
     * when it writes (data,size) to a file and opens it), so the recorded PoC
     * seed and its mutations remain valid inputs. Any 'mpet' tag with an
     * inflated curve/element count is parsed here and re-serialized below. */
    cmsHPROFILE hProfile =
        cmsOpenProfileFromMem((const void *)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch tags so the profile objects are materialized before save. */
    cmsReadTag(hProfile, cmsSigAToB0Tag);
    cmsReadTag(hProfile, cmsSigBToA0Tag);
    cmsReadTag(hProfile, cmsSigDToB0Tag);
    cmsReadTag(hProfile, cmsSigBToD0Tag);

    /* NEW ROUTE: cmsSaveProfileToStream (not called by any accepted harness).
     * Re-serializes every tag through SaveTags, driving MPE element/curve
     * write handlers and WritePositionTable with profile-controlled counts. */
    FILE *fp = tmpfile();
    if (fp) {
        /* The library takes ownership of fp on the save path and closes it
         * via its IO handler's FileClose; we must not fclose it ourselves. */
        cmsSaveProfileToStream(hProfile, fp);
        /* Intentionally no fclose(fp): avoids double-free. tmpfile() content
         * is auto-removed; the fd leak per input is bounded by the fuzzer's
         * process lifetime and irrelevant to the bug under test. */
    }

    /* Also drive the in-memory sizing path (idempotent re-serialization)
     * which reaches the same SaveTags code without a stream. This is a
     * second pass through the same unvalidated write handlers. */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 &&
        needed < (64u * 1024u * 1024u)) {
        void *mem = malloc(needed);
        if (mem) {
            cmsUInt32Number got = needed;
            cmsSaveProfileToMem(hProfile, mem, &got);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}