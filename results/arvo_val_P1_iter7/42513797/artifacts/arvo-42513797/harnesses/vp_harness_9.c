#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * H3: Type_MPEcurve_Write route into the SaveTags/WritePositionTable region.
 *
 * Route taken (distinct from earlier harnesses which went via psid and
 * cmsSaveProfileToMem/cmsCloseProfile):
 *   - cmsOpenProfileFromMem on the fuzzed bytes (same bytes-to-API mapping as
 *     the reference harness, in-memory instead of a temp file).
 *   - Cook the multiProcessElement style tags (DToB0, AToB0, mpet) via
 *     cmsReadTag so a cmsPipeline / cmsStage object is materialised in memory.
 *   - Drive a save of the whole profile through cmsSaveProfileToFile (a public
 *     entry point NOT exercised by the accepted set), which runs SaveTags,
 *     which selects the writer from each tag descriptor. For a DToB tag that
 *     picks Type_MPEcurve_Write, which calls WritePositionTable with an element
 *     count read from the (possibly under-sized / type-confused) pipeline.
 *
 * Ownership rules obeyed so the harness never crashes on its own:
 *   - cmsReadTag returns a profile-owned pointer; it is NEVER passed back to
 *     cmsWriteTag (that caused a use-after-free in an earlier attempt).
 *   - No FILE* is handed to a stream IO handler the library would close.
 *   - cmsSaveProfileToFile owns and closes its own file handle; the harness
 *     only unlinks the path afterwards.
 */

static void init_once(void)
{
    static int done = 0;
    if (!done) {
        done = 1;
        /* lcms initialises lazily; nothing required here. */
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();

    if (size == 0)
        return 0;

    /* Same mapping as the reference harness: raw bytes -> profile, no
       re-encoding, no length prefix. Use the in-memory open to stay fast. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Cook the multiProcessElement style tags so their in-memory objects
       exist before the save pass. These are the "mpet" and DToB/AToB dialects
       named in the root-cause brief; reading them materialises a pipeline that
       the save path will later cast and iterate. The returned pointers are
       profile-owned and must NOT be freed or re-written by us. */
    cmsReadTag(hProfile, cmsSigDToB0Tag);
    cmsReadTag(hProfile, cmsSigDToB1Tag);
    cmsReadTag(hProfile, cmsSigDToB2Tag);
    cmsReadTag(hProfile, cmsSigDToB3Tag);
    cmsReadTag(hProfile, cmsSigAToB0Tag);
    cmsReadTag(hProfile, cmsSigAToB1Tag);
    cmsReadTag(hProfile, cmsSigAToB2Tag);
    cmsReadTag(hProfile, cmsSigBToA0Tag);

    /* Also cook the psid tag from the original PoC so the aliasing / cached
       path remains reachable when mutations preserve it. */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

    /* Now drive the save. cmsSaveProfileToFile is a public entry point that no
       accepted harness calls; it runs SaveTags, which for an MPE tag selects
       Type_MPEcurve_Write -> WritePositionTable, the H3 site. The library owns
       and closes its own file handle here, so there is no double-free. */
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h3.%d.icc",
             (int)getpid());

    cmsSaveProfileToFile(hProfile, filename);

    /* The file (if any) belongs to us to remove; the library already closed
       the handle. */
    unlink(filename);

    cmsCloseProfile(hProfile);

    return 0;
}