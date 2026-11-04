#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * H4: SaveTags dispatch loop.
 *
 * Route: cmsOpenProfileFromMem -> cmsSaveProfileToFile (NOT yet exercised by
 * the accepted set, which uses cmsSaveProfileToMem / cmsSaveProfileToStream).
 *
 * cmsSaveProfileToFile is a distinct public entry point into the same region:
 * it opens a file-based IOhandler and calls cmsSaveProfileToIOhandler, which
 * runs SaveTags twice (offset pass + write pass) over every writable tag in
 * the parsed profile. SaveTags dispatches each supported tag to its
 * WritePtr handler using TagDescriptor->ElemCount and the parsed in-memory
 * Data pointer, trusting that the structure built on the read path matches
 * the stored count. Any tag whose writer trusts a stored count (not only
 * ProfileSequenceId) can overrun through this single dispatch loop.
 *
 * We let the fuzzer own the whole ICC container: the raw (data,size) bytes
 * are handed to cmsOpenProfileFromMem exactly as the reference harness hands
 * them to the file-based open (same bytes-to-API mapping, no re-encoding), so
 * the recorded PoC remains a valid seed. We then drive the parsed profile
 * through the file-based save route, and additionally re-run a second save
 * into memory to exercise the two-pass / re-entrant writer state before the
 * profile is closed.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128)
        return 0;

    /* Open the profile straight from the fuzzed bytes -- same mapping as the
       reference harness, so the PoC seed is preserved verbatim. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void *)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* New route: file-based save. cmsSaveProfileToFile -> cmsSaveProfileToIOhandler
       -> SaveTags (twice). This is a public entry point not used by the
       accepted harnesses and walks the SaveTags dispatch loop over every
       writable tag in the profile. */
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h4.%d.icc", (int)getpid());
    cmsSaveProfileToFile(hProfile, filename);
    unlink(filename);

    /* Explore the same parsed state through the memory sizing path as well:
       first query required size, then write into an exact-sized buffer. This
       re-enters SaveTags on the same unvalidated in-memory profile and can
       reveal state only reached when the second (write) pass runs with a
       non-NULL io. */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 &&
        needed < (64u * 1024u * 1024u)) {
        void *buf = malloc(needed);
        if (buf) {
            cmsUInt32Number got = needed;
            cmsSaveProfileToMem(hProfile, buf, &got);
            free(buf);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}