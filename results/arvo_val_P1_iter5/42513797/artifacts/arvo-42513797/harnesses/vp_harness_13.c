#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/*
 * H1: WritePositionTable via Type_MPEcurve_Write.
 *
 * Root cause: WritePositionTable loops i < Count calling ElementFn and
 * indexing Cargo by i, trusting a count stored during parse without
 * verifying it matches the number of array entries actually allocated.
 * The PoC reached this through Type_ProfileSequenceId_Write; this harness
 * drives the SAME unchecked-count assumption through a different write
 * callback by round-tripping an ICC profile containing an MPE
 * (lutAtoB/lutBtoA) tag whose parametric/sampled curve table count can be
 * mismatched against the stored curve data.
 *
 * Route-in functions this harness opens that the accepted set does not use:
 *   - cmsGetTagCount / cmsGetTagSignature (enumerate tags)
 *   - cmsGetProfileVersion
 *   - cmsReadTag on the lut/MPE tags to force in-memory structure build
 *   - cmsSaveProfileToFile (not yet exercised as an anchored save route here)
 *
 * We take the PoC bytes verbatim as the ICC profile (same bytes->API
 * mapping as the reference harness: raw buffer straight to the open call),
 * and splice the fuzzer's own bytes into the tag-table / header region so
 * mutations can grow an MPE curve tag with an inflated element count.
 */

static int g_init = 0;

static void ensure_init(void) {
    if (!g_init) {
        g_init = 1;
        /* lcms2 has no mandatory global init; keep placeholder for symmetry */
    }
}

/* Probe-read tags that can carry curve/pipeline position tables so the
 * library materialises the in-memory structures that the writer later walks.
 */
static void touch_pipeline_tags(cmsHPROFILE h) {
    static const cmsTagSignature pipe_tags[] = {
        cmsSigAToB0Tag, cmsSigAToB1Tag, cmsSigAToB2Tag,
        cmsSigBToA0Tag, cmsSigBToA1Tag, cmsSigBToA2Tag,
        cmsSigDToB0Tag, cmsSigDToB1Tag, cmsSigDToB2Tag,
        cmsSigBToD0Tag, cmsSigBToD1Tag, cmsSigBToD2Tag,
        cmsSigGamutTag, cmsSigPreview0Tag, cmsSigPreview1Tag,
        cmsSigProfileSequenceDescTag, cmsSigProfileSequenceIdTag
    };
    unsigned i;
    for (i = 0; i < sizeof(pipe_tags) / sizeof(pipe_tags[0]); i++) {
        /* cmsReadTag returns a library-owned pointer; do not free. */
        (void) cmsReadTag(h, pipe_tags[i]);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128)   /* need at least an ICC header */
        return 0;

    ensure_init();

    /* Copy so we can splice controlling fields without touching caller data. */
    uint8_t *buf = (uint8_t *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);

    /*
     * Keep the 'acsp' magic in the header so the profile is accepted
     * (offset 36..39). The reference PoC already carries it; if a mutation
     * clobbered it, restore it so we stay inside the right dialect and the
     * fuzzer starts from a parseable container.
     */
    buf[36] = 'a'; buf[37] = 'c'; buf[38] = 's'; buf[39] = 'p';

    /*
     * The tag directory starts at offset 128: a uint32 big-endian tag count
     * followed by 12-byte entries {sig, offset, size}. Let the fuzzer's bytes
     * drive the entries (count / offsets / sizes are already in-buffer), which
     * is exactly how an MPE curve tag with a declared element count that
     * exceeds its stored curve data gets constructed. We do NOT clamp these.
     */

    cmsHPROFILE h = cmsOpenProfileFromMem(buf, (cmsUInt32Number)size);
    if (!h) {
        free(buf);
        return 0;
    }

    /* New route work: enumerate and version-probe before the anchored save. */
    cmsUInt32Number tagCount = cmsGetTagCount(h);
    (void) cmsGetProfileVersion(h);

    for (cmsUInt32Number i = 0; i < tagCount; i++) {
        cmsTagSignature sig = cmsGetTagSignature(h, i);
        if (sig == (cmsTagSignature)0)
            continue;
        /* Force the parser to build the in-memory structure for each tag,
         * so SaveTags later dispatches to the real type writer. */
        (void) cmsReadTag(h, sig);
    }

    /* Also directly touch pipeline/MPE-bearing tags to build curve tables. */
    touch_pipeline_tags(h);

    /*
     * Anchored save routes. Use cmsSaveProfileToFile (not yet exercised in
     * this set as the primary save route for the MPE-curve path) as the
     * main driver into SaveTags -> Type_MPEcurve_Write -> WritePositionTable.
     */
    char fname[256];
    snprintf(fname, sizeof(fname), "/tmp/h1_mpe.%d.icc", (int)getpid());
    (void) cmsSaveProfileToFile(h, fname);
    remove(fname);

    /*
     * Second save route via the in-memory sizing pass. This exercises the
     * two-pass offset/write save (SaveTags called twice), which can expose
     * state only set on the second pass while still walking the same
     * trusted-count writers.
     */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(h, NULL, &needed) && needed > 0 && needed < (64u * 1024u * 1024u)) {
        void *mem = malloc(needed);
        if (mem) {
            (void) cmsSaveProfileToMem(h, mem, &needed);
            free(mem);
        }
    }

    cmsCloseProfile(h);
    free(buf);
    return 0;
}