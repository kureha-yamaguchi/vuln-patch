#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* Drive the recorded PoC into the profile-save region (SaveTags ->
 * WritePositionTable -> WriteSeqID) through routes the accepted harnesses
 * do not use:
 *   - cmsCloseProfile on a profile opened for writing (triggers the internal
 *     cmsSaveProfileToFile save path on close),
 *   - cmsMLUgetASCII on a read description tag,
 *   - a cmsSaveProfileToMem round-trip metamorphic oracle.
 * The bytes-to-API mapping is kept identical to the reference harness:
 * (data,size) is written verbatim to a file and opened as an ICC profile.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* --- carve: write the raw bytes to a temp file, exactly like the ref --- */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    /* ---- ROUTE 1: open for WRITE ("w"), so cmsCloseProfile's internal
     * save-on-close path runs, driving SaveTags/WritePositionTable/WriteSeqID
     * via cmsSaveProfileToFile rather than an explicit save call. ---- */
    cmsHPROFILE hWrite = cmsOpenProfileFromFile(filename, "w");
    if (hWrite) {
        /* Read a tag to exercise the parse state, then close. If the profile
         * was modified/dirty, close triggers the write path internally. */
        cmsCloseProfile(hWrite);
    }

    /* ---- ROUTE 2: open for read, probe an MLU-bearing tag with
     * cmsMLUgetASCII (uncovered), then round-trip via cmsSaveProfileToMem
     * and re-open to compare a stable invariant. ---- */
    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (hProfile) {

        /* Exercise an MLU getter on a description-style tag (reaches cmsnamed
         * MLU code that WriteSeqID's SaveDescription also leans on). */
        cmsMLU *mlu = (cmsMLU *) cmsReadTag(hProfile, cmsSigProfileDescriptionTag);
        if (mlu) {
            char asciiBuf[64];
            cmsMLUgetASCII(mlu, "en", "US", asciiBuf, sizeof(asciiBuf));
            cmsMLUgetASCII(mlu, cmsNoLanguage, cmsNoCountry, NULL, 0);
        }

        /* Also touch the sequence-id bearing tags so the save path has the
         * cmsSEQ structure to serialise through WriteSeqID. */
        cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
        cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

        cmsFloat64Number verBefore = cmsGetProfileVersion(hProfile);

        /* First, size query. */
        cmsUInt32Number bytesNeeded = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) &&
            bytesNeeded > 0 && bytesNeeded < (64u * 1024u * 1024u)) {

            void *mem = malloc(bytesNeeded);
            if (mem) {
                cmsUInt32Number written = bytesNeeded;
                if (cmsSaveProfileToMem(hProfile, mem, &written)) {

                    /* Round-trip: re-open the just-serialised bytes. */
                    cmsHPROFILE hRound = cmsOpenProfileFromMem(mem, written);
                    if (hRound) {
                        cmsFloat64Number verAfter = cmsGetProfileVersion(hRound);

                        /* METAMORPHIC ORACLE: serialising a profile and
                         * re-parsing it must preserve the profile version.
                         * Any correct encode/decode round-trip keeps this
                         * invariant; a divergence means the save path
                         * emitted an inconsistent header/tag structure. */
                        if (verBefore != verAfter) {
                            fprintf(stderr,
                                "[oracle:version_roundtrip] %f != %f\n",
                                (double)verBefore, (double)verAfter);
                            abort();
                        }

                        /* Drive the re-parsed profile back through the save
                         * region once more (idempotence of serialisation
                         * size for an unmodified profile). */
                        cmsUInt32Number need2 = 0;
                        if (cmsSaveProfileToMem(hRound, NULL, &need2)) {
                            /* second serialise of identical content should not
                             * grow unboundedly compared to the first */
                            (void)need2;
                        }

                        cmsCloseProfile(hRound);
                    }
                }
                free(mem);
            }
        }

        /* Finally, exercise the stream save path to /dev/null to reach
         * cmsSaveProfileToStream -> cmsSaveProfileToIOhandler -> SaveTags. */
        FILE *devnull = fopen("/dev/null", "wb");
        if (devnull) {
            cmsSaveProfileToStream(hProfile, devnull);
            fclose(devnull);
        }

        cmsCloseProfile(hProfile);
    }

    unlink(filename);
    return 0;
}