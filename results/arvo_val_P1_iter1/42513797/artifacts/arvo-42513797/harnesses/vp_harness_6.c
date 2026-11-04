#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Root cause under study:
 *   WriteSeqID()/WritePositionTable() iterate Count == Seq->n entries of
 *   Seq->seq[], but the cmsSEQ object came from a parsed (attacker-controlled)
 *   profile. The 'n' field and the actual allocated 'seq[]' array can disagree
 *   (the ProfileSequenceId / ProfileSequenceDesc parser sizes one from the
 *   stream and the write side trusts 'n'), so WriteSeqID reads seq[n] out of
 *   bounds during save.
 *
 * The already-found crash walks: parse file -> cmsSaveProfileToFile -> SaveTags
 *   -> Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID (OOB READ,
 *   or a double-free during teardown).
 *
 * This harness keeps the EXACT bytes-to-API mapping of the reference harness
 * (raw (data,size) written to a temp file, opened as an ICC profile), but:
 *
 *   1) EXPLORE FIRST, before the anchoring save call, through DIFFERENT public
 *      entry points of the same save region that no existing target reaches:
 *          - cmsSaveProfileToMem   (two-phase: query size, then fill buffer)
 *          - cmsSaveProfileToStream (FILE* route, distinct from the file route)
 *      These drive SaveTags/WritePositionTable/WriteSeqID along *different*
 *      stacks than cmsSaveProfileToFile, so a fault here has a different
 *      innermost-to-outermost frame set than the recorded crash.
 *
 *   2) Add a metamorphic oracle no sanitizer performs: a correct save must be
 *      self-consistent across the "to memory" and "to stream" routes. Both
 *      traverse the same SaveTags logic over the same in-memory profile, so if
 *      one reports needing N bytes and the other actually writes M != N bytes,
 *      the write-side size accounting (the very logic WritePositionTable uses to
 *      fill the directory) disagrees with itself -> report [oracle:save_size].
 *
 *   3) Only AFTER exploration do we hit the original cmsSaveProfileToFile anchor
 *      so the recorded PoC still reproduces for the gate.
 */

static long stream_written_bytes(cmsHPROFILE h) {
    /* Route through cmsSaveProfileToStream using a temp FILE*, measure bytes. */
    char fn[256];
    sprintf(fn, "/tmp/libfuzzer.stream.%d.icc", getpid());
    FILE *fp = fopen(fn, "wb+");
    if (!fp) return -1;

    cmsBool ok = cmsSaveProfileToStream(h, fp);
    long n = -1;
    if (ok) {
        long pos = ftell(fp);
        if (pos >= 0) n = pos;
    }
    fclose(fp);
    unlink(fn);
    return ok ? n : -1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: raw bytes -> file. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (!hProfile) {
        unlink(filename);
        return 0;
    }

    /* Touch a couple of tags so the profile's in-memory tag objects (including
     * any ProfileSequenceId/ProfileSequenceDesc) are materialised before save. */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

    /* ---- EXPLORE BEFORE ANCHOR ---------------------------------------- */

    /* (A) cmsSaveProfileToMem two-phase route. First query required size. */
    cmsUInt32Number needed = 0;
    cmsBool memQueryOk = cmsSaveProfileToMem(hProfile, NULL, &needed);

    long memWritten = -1;
    if (memQueryOk && needed > 0 && needed < (64u * 1024u * 1024u)) {
        void *buf = malloc(needed);
        if (buf) {
            cmsUInt32Number got = needed;
            /* This drives SaveTags -> Type_ProfileSequenceId_Write ->
             * WritePositionTable -> WriteSeqID along the MEM stack, a path
             * no existing target reaches. */
            if (cmsSaveProfileToMem(hProfile, buf, &got)) {
                memWritten = (long)got;
            }
            free(buf);
        }
    }

    /* (B) cmsSaveProfileToStream route (distinct stack from the file route). */
    long streamWritten = stream_written_bytes(hProfile);

    /* ---- METAMORPHIC ORACLE ------------------------------------------- */
    /* Any correct implementation must produce the same byte count regardless
     * of sink, because all three routes funnel through the identical SaveTags
     * size-accounting that WritePositionTable fills the directory from.
     * A disagreement means the write-side length bookkeeping is internally
     * inconsistent -- the same class of defect that lets WriteSeqID run off
     * the end of seq[]. No sanitizer checks this. */
    if (memQueryOk && memWritten >= 0) {
        if ((long)needed != memWritten) {
            fprintf(stderr,
                "[oracle:save_size] cmsSaveProfileToMem queried %u bytes but wrote %ld\n",
                needed, memWritten);
            abort();
        }
    }
    if (memWritten >= 0 && streamWritten >= 0) {
        if (memWritten != streamWritten) {
            fprintf(stderr,
                "[oracle:save_size] mem route wrote %ld bytes, stream route wrote %ld\n",
                memWritten, streamWritten);
            abort();
        }
    }

    /* ---- ANCHOR: original crash path ---------------------------------- */
    /* Keep the recorded-PoC reproduction path last so exploration runs first
     * on the fixed build; on the vulnerable build the PoC still reaches here. */
    cmsSaveProfileToFile(hProfile, "random.icc");

    cmsCloseProfile(hProfile);
    unlink(filename);
    unlink("random.icc");

    return 0;
}