#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/*
 * Root cause under study: the profile-writing path (cmsSaveProfileTo*)
 * trusts tag structures parsed from an attacker-controlled profile.
 * Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID
 * indexes Seq->seq[n] for n in [0, Seq->n), but Seq->n and the actual
 * allocated seq[] array can disagree (the array was sized from a LUT
 * read that allocated a mismatched amount), leading to a heap OOB read.
 *
 * The reference harness reaches the write path via cmsSaveProfileToFile.
 * This harness opens a DIFFERENT public route into the same region:
 *   - cmsOpenProfileFromMem (parse the fuzzed bytes directly, no temp file)
 *   - cmsSaveProfileToMem   (the memory-sink writer, a sibling entry point
 *                            no accepted harness drives into the write path
 *                            for THIS input)
 * and additionally cmsGetProfileVersion / cmsGetProfileContextID, which the
 * writer consults, so we exercise those accessors on the same parsed state.
 *
 * All three of SaveTags / cmsSaveProfileToIOhandler / the Type_*_Write
 * callbacks are reached through cmsSaveProfileToMem, giving a distinct
 * crash stack (innermost may be the same WriteSeqID, but the route in is
 * the memory writer rather than the file writer).
 *
 * Metamorphic oracle: BytesNeeded computed in the size-query pass must be
 * consistent with a successful full write. If the size query succeeds but
 * the full write into exactly that many bytes fails (or vice versa), the
 * writer disagreed with itself about how much it would produce — a real
 * implementation invariant that no sanitizer checks.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Parse the fuzzed bytes as an ICC profile straight from memory.
       Same bytes-to-API mapping as the seed: the whole buffer IS the
       profile, no length prefix, no re-encoding. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number) size);
    if (!hProfile)
        return 0;

    /* Touch accessors the writer itself consults on the parsed state. */
    (void) cmsGetProfileVersion(hProfile);
    (void) cmsGetProfileContextID(hProfile);

    /* Force materialisation of tags that feed the write path (e.g. the
       profile-sequence-id / LUT-derived structures). Reading them makes
       the subsequent write cook them rather than blind-copy. */
    (void) cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    (void) cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    (void) cmsReadTag(hProfile, cmsSigAToB0Tag);
    (void) cmsReadTag(hProfile, cmsSigBToA0Tag);

    /* ---- Pass 1: size query via the memory writer (sibling entry point) ---- */
    cmsUInt32Number BytesNeeded = 0;
    cmsBool rcQuery = cmsSaveProfileToMem(hProfile, NULL, &BytesNeeded);

    if (rcQuery && BytesNeeded > 0) {
        /* ---- Pass 2: full write into exactly the promised buffer ---- */
        void *mem = malloc(BytesNeeded);
        if (mem) {
            cmsUInt32Number avail = BytesNeeded;
            cmsBool rcWrite = cmsSaveProfileToMem(hProfile, mem, &avail);

            /* Metamorphic invariant: a successful size query must be
               honoured by a successful write into that size, and the
               writer must not claim to need more than it originally
               promised. */
            if (!rcWrite) {
                fprintf(stderr,
                    "[oracle:save-mem-inconsistent] size-query succeeded "
                    "(%u bytes) but full write failed\n", BytesNeeded);
                abort();
            }
            if (avail > BytesNeeded) {
                fprintf(stderr,
                    "[oracle:save-mem-grew] write reported %u bytes used "
                    "but query promised only %u\n", avail, BytesNeeded);
                abort();
            }
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}