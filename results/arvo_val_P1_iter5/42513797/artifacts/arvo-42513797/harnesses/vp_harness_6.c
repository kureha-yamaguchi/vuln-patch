#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

#include <stdio.h>
#include <string.h>

/* Anchor: feed the whole (data,size) buffer to the profile loader exactly the
 * way the reference harness does (no length prefix, no re-encoding), so the
 * recorded PoC remains a valid seed.  Then EXPLORE: drive SaveTags (H4) through
 * cmsSaveProfileToFile and cmsSaveProfileToStream -- entry points not yet
 * exercised by any accepted harness -- instead of the already-covered
 * cmsSaveProfileToMem.  Any tag whose write handler trusts a stored count
 * (ProfileSequenceId, MPE curves, ...) is walked for every supported tag in the
 * SaveTags dispatch loop, so multiple count-trusting writers are hit along a
 * fresh save route.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the reference harness's byte-to-API mapping: write the raw bytes to
     * a file and open it with cmsOpenProfileFromFile.  This is exactly how the
     * PoC was shaped, so the seed still reaches SaveTags. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (hProfile) {

        /* ROUTE 1 (new): save straight to a file.  cmsSaveProfileToFile is in
         * the reachable region and is NOT exercised by any accepted harness.
         * It funnels into cmsSaveProfileToIOhandler -> SaveTags, driving every
         * supported tag through its count-trusting WritePtr handler. */
        char outname[256];
        sprintf(outname, "/tmp/libfuzzer.%d.out.icc", (int)getpid());
        cmsSaveProfileToFile(hProfile, outname);
        unlink(outname);

        /* ROUTE 2 (new): save to a FILE* stream.  cmsSaveProfileToStream is
         * also unexercised and takes a different IOhandler path into the same
         * SaveTags dispatch loop, exercising the two-pass offset/write logic. */
        char streamname[256];
        sprintf(streamname, "/tmp/libfuzzer.%d.stream.icc", (int)getpid());
        FILE *sfp = fopen(streamname, "wb");
        if (sfp) {
            cmsSaveProfileToStream(hProfile, sfp);
            fclose(sfp);
            unlink(streamname);
        }

        /* ROUTE 3 (anchor on prior coverage, but useful as an oracle): save to
         * memory, which runs SaveTags once to size and once to write.  If the
         * in-memory profile's stored tag counts disagree with what was actually
         * allocated on read, the writer walks past the array just like the PoC.
         * Compare the size reported by the sizing pass against the bytes the
         * write pass actually produced: for any correct implementation they must
         * match, since both passes walk the same structures. */
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {
            void *mem = malloc(needed);
            if (mem) {
                cmsUInt32Number produced = needed;
                if (cmsSaveProfileToMem(hProfile, mem, &produced)) {
                    /* Both passes derive from the same tag structures; a sizing
                     * pass that reports fewer bytes than the write pass emits
                     * indicates the count the writers trust changed between the
                     * two passes -- a count/allocation mismatch symptom. */
                    if (produced > needed) {
                        fprintf(stderr,
                            "[oracle:savemem-size] write pass produced %u bytes "
                            "but sizing pass reserved only %u\n",
                            (unsigned)produced, (unsigned)needed);
                        abort();
                    }
                }
                free(mem);
            }
        }

        cmsCloseProfile(hProfile);
    }

    unlink(filename);
    return 0;
}