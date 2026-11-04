#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* Silence library error logging so we run fast and don't abort on signalled errors. */
static void QuietLog(cmsContext id, cmsUInt32Number code, const char* txt) {
    (void)id; (void)code; (void)txt;
}

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (g_init == 0) {
        cmsSetLogErrorHandler(QuietLog);
        g_init = 1;
    }

    /* The PoC is a raw ICC profile blob. Keep the reference harness's
       bytes-to-API mapping: feed (data,size) straight to the in-memory
       profile opener. The fuzzer mutates header/tag-directory bytes,
       including the inflated profile-sequence 'n' count that drives
       WritePositionTable / WriteSeqID past the allocated seq[] array. */
    if (size < 128)
        return 0;

    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*)data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* ---- Route 1: two-pass size query + write via cmsSaveProfileToMem ----
       First call with NULL buffer computes BytesNeeded (SaveTags pass #1 only,
       since IOhandler-from-NULL). Second call writes into the sized buffer.
       Both passes dispatch Type_ProfileSequenceId_Write through SaveTags. */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 && needed < (64u * 1024u * 1024u)) {

        void* buf = malloc(needed);
        if (buf) {
            cmsUInt32Number written = needed;
            cmsBool ok = cmsSaveProfileToMem(hProfile, buf, &written);

            if (ok) {
                /* Oracle: the second pass must not write more than the first
                   pass claimed it would need. A correct implementation always
                   produces a write size <= the queried size; a mismatch means
                   the two SaveTags passes disagreed about how much the trusted
                   count writers emit (the exact inconsistency the overflow
                   stems from). */
                if (written > needed) {
                    fprintf(stderr,
                        "[oracle:save-size-grow] second pass wrote %u bytes but "
                        "size query said %u\n",
                        (unsigned)written, (unsigned)needed);
                    abort();
                }

                /* ---- Route 2 (NEW): re-parse the just-saved profile and save
                   it AGAIN. This reaches Type_ProfileSequenceId_Write /
                   WriteSeqID on a second, independently constructed cmsSEQ,
                   driving the same trusted-count assumption through a fresh
                   read->write cycle (idempotence of round-trip). No accepted
                   harness opens the re-serialized bytes. */
                cmsHPROFILE hRound = cmsOpenProfileFromMem(buf, written);
                if (hRound) {
                    cmsUInt32Number needed2 = 0;
                    if (cmsSaveProfileToMem(hRound, NULL, &needed2) &&
                        needed2 > 0 && needed2 < (64u * 1024u * 1024u)) {

                        void* buf2 = malloc(needed2);
                        if (buf2) {
                            cmsUInt32Number written2 = needed2;
                            if (cmsSaveProfileToMem(hRound, buf2, &written2)) {
                                /* Idempotence oracle: a profile re-read from a
                                   canonical serialization should serialize to the
                                   same length again. A size that keeps growing on
                                   each round-trip indicates the writer is emitting
                                   records for entries that were never allocated on
                                   the read side. */
                                if (written2 > written &&
                                    (written2 - written) > 4096u) {
                                    fprintf(stderr,
                                        "[oracle:roundtrip-grow] serialized size "
                                        "grew from %u to %u across a round-trip\n",
                                        (unsigned)written, (unsigned)written2);
                                    abort();
                                }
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

    /* ---- Route 3 (NEW entry point): cmsSaveProfileToFile. This is the
       top crash frame (#5) and is NOT exercised by the accepted set. It
       drives the same original hProfile through the file IOhandler path,
       so Type_ProfileSequenceId_Write is dispatched via a distinct
       cmsOpenIOhandlerFromFile backend rather than the NULL/mem backends. */
    {
        char filename[256];
        snprintf(filename, sizeof(filename), "/tmp/h3_sibling.%ld.icc",
                 (long)size);
        cmsSaveProfileToFile(hProfile, filename);
        remove(filename);
    }

    cmsCloseProfile(hProfile);
    return 0;
}