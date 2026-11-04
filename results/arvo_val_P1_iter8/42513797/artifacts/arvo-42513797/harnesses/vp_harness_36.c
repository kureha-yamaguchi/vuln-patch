#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "lcms2.h"

/* H7: cmsSaveProfileToMem route into cmsSaveProfileToIOhandler -> SaveTags
 * -> Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID.
 *
 * NEW ROUTE: this harness opens the profile from memory and drives the save
 * through cmsSaveProfileToMem (two-pass: size query then buffer fill), a
 * public entry point no accepted harness reaches the crash region through.
 * It also queries cmsGetProfileVersion / cmsGetProfileContextID along the way.
 */

static void init_once(void) {
    static int done = 0;
    if (!done) {
        cmsSetLogErrorHandler(NULL);  /* silence errors, keep fast */
        done = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    init_once();

    /* Anchor: feed the raw bytes straight into the in-memory profile opener,
     * exactly as the reference harness feeds them to the file opener. No
     * re-encoding, no length prefix. The recorded PoC is a valid 'acsp'
     * profile carrying the malformed tag, so it parses here too. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data,
                                                 (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Touch a couple of public read accessors to exercise additional
     * region entry points and keep the parsed state live. */
    (void) cmsGetProfileVersion(hProfile);
    (void) cmsGetProfileContextID(hProfile);

    /* H7 route: save to memory. Pass #1 queries the size needed (this already
     * runs the full SaveTags re-serialization internally, reaching
     * Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID). */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {
        /* Pass #2 actually serializes into the buffer, re-driving the same
         * path a second time through the allocated output. */
        void *buf = malloc(needed);
        if (buf) {
            cmsUInt32Number len = needed;
            cmsSaveProfileToMem(hProfile, buf, &len);
            free(buf);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}