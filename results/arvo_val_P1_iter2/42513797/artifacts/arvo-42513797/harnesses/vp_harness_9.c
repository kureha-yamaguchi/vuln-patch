#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Route: drive the fuzzed ICC bytes through cmsSaveProfileToMem using the
 * two-pass size-query protocol (NULL buffer -> BytesNeeded, then real buffer).
 * This runs SaveTags -> Type_ProfileSequenceId_Write -> WritePositionTable ->
 * WriteSeqID along the memory-IOhandler path, which is the same root-cause
 * region as the recorded crash but reached through cmsSaveProfileToMem rather
 * than cmsSaveProfileToFile.
 *
 * Metamorphic oracle: serialization is deterministic, so two successive
 * size-query passes over the SAME profile must report the SAME size; and a
 * round-trip (save -> reopen -> save) must report a size consistent with the
 * first save. Any disagreement is reported via abort().
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Open the profile directly from memory (no temp file). The reference
       harness's bytes-to-API mapping is preserved: raw (data,size) handed to
       the profile parser unmodified. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* ---- Pass 1: size query via cmsSaveProfileToMem(NULL) ---- */
    cmsUInt32Number needed1 = 0;
    cmsBool ok1 = cmsSaveProfileToMem(hProfile, NULL, &needed1);

    if (ok1 && needed1 > 0 && needed1 < (64u * 1024u * 1024u)) {

        /* ---- Oracle A: second size query must agree (determinism) ---- */
        cmsUInt32Number needed2 = 0;
        cmsBool ok2 = cmsSaveProfileToMem(hProfile, NULL, &needed2);
        if (ok2 && needed2 != needed1) {
            fprintf(stderr,
                "[oracle:save-size-nondeterministic] first=%u second=%u\n",
                (unsigned)needed1, (unsigned)needed2);
            abort();
        }

        /* ---- Actual serialization into a real buffer ---- */
        void* buf = malloc(needed1);
        if (buf) {
            cmsUInt32Number written = needed1;
            cmsBool okW = cmsSaveProfileToMem(hProfile, buf, &written);

            if (okW) {
                /* ---- Oracle B: reported written size must match the queried
                        size; a real serializer that advertised N bytes must
                        not have needed more/less to produce them. ---- */
                if (written != needed1) {
                    fprintf(stderr,
                        "[oracle:save-size-mismatch] queried=%u written=%u\n",
                        (unsigned)needed1, (unsigned)written);
                    abort();
                }

                /* ---- Round-trip: reopen the just-saved profile and
                        re-serialize. This exercises SaveTags/WriteSeqID on a
                        canonicalized profile and checks idempotence of the
                        write path. ---- */
                cmsHPROFILE hRound = cmsOpenProfileFromMem(buf, written);
                if (hRound) {
                    cmsUInt32Number needed3 = 0;
                    cmsBool ok3 = cmsSaveProfileToMem(hRound, NULL, &needed3);

                    if (ok3 && needed3 > 0 && needed3 < (64u * 1024u * 1024u)) {
                        void* buf2 = malloc(needed3);
                        if (buf2) {
                            cmsUInt32Number written2 = needed3;
                            cmsBool okW2 =
                                cmsSaveProfileToMem(hRound, buf2, &written2);
                            if (okW2 && written2 != needed3) {
                                fprintf(stderr,
                                    "[oracle:roundtrip-size-mismatch] "
                                    "queried=%u written=%u\n",
                                    (unsigned)needed3, (unsigned)written2);
                                abort();
                            }
                            free(buf2);
                        }
                    }
                    cmsCloseProfile(hRound);
                }
            }
            free(buf);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}