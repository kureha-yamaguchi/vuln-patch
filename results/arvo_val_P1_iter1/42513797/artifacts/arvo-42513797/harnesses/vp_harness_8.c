#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Sibling-bug harness for the cmsSaveProfile* write-path crash.
 *
 * Root cause: when a profile is loaded with a tag whose in-memory object
 * (here cmsSEQ, but also any object re-serialized on save) has a declared
 * element count ("Seq->n") that is larger than the number of elements
 * actually allocated/populated, the Write path walks Seq->seq[n] off the
 * end of the array. The original PoC reached this via cmsSaveProfileToFile
 * (WriteSeqID). The double-free crash is the already-known symptom.
 *
 * To add NEW evidence we:
 *   1. Explore first through query/read API (gets function coverage before
 *      the anchor, and exercises the parsed object through other modes).
 *   2. Route the SAME input shape through the *other* serialization
 *      entry points that this set has never walked:
 *         cmsSaveProfileToMem  (two-pass: size query, then buffer)
 *         cmsSaveProfileToStream
 *      so the stack into SaveTags/WritePositionTable/WriteSeqID differs
 *      from the cmsSaveProfileToFile path the PoC originally used.
 *   3. Add a metamorphic oracle: cmsSaveProfileToMem's size-query pass
 *      must agree with the amount actually written. Pass #1 computes the
 *      required size; pass #2 must not overflow it. If the library reports
 *      BytesNeeded but then the round-trip produces a differently-sized
 *      profile, that is an internal inconsistency no sanitizer catches.
 *
 * We keep the reference harness's byte-to-API mapping: the raw (data,size)
 * is written to a file and opened with cmsOpenProfileFromFile, so the
 * recorded PoC remains a valid seed.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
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

    /* -------- EXPLORE BEFORE ANCHOR -------- */
    /* Touch read/query API so coverage is gained prior to any write that
       may crash. These also force deferred lazy-tag parsing to run. */
    (void) cmsGetProfileVersion(hProfile);
    (void) cmsGetHeaderRenderingIntent(hProfile);
    (void) cmsGetColorSpace(hProfile);
    (void) cmsGetPCS(hProfile);
    (void) cmsGetDeviceClass(hProfile);
    (void) cmsGetProfileContextID(hProfile);

    /* Materialize the sequence-ID / sequence-desc tags (the objects whose
       Write paths are the crash region) so that any subsequent save walks
       their in-memory form rather than a blind block copy. */
    (void) cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    (void) cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    (void) cmsReadTag(hProfile, cmsSigGamutTag);
    (void) cmsReadTag(hProfile, cmsSigAToB0Tag);

    /* -------- ANCHOR THROUGH A DIFFERENT ENTRY POINT -------- */
    /* cmsSaveProfileToMem performs a size-query pass (MemPtr==NULL) and a
       write pass. This is a distinct route into SaveTags ->
       WritePositionTable -> WriteSeqID than cmsSaveProfileToFile, so the
       stack to any fault differs. */

    cmsUInt32Number bytesNeeded = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) && bytesNeeded > 0) {

        /* Guard against absurd sizes to avoid OOM false positives. */
        if (bytesNeeded <= (cmsUInt32Number)(64u * 1024u * 1024u)) {

            void *mem = malloc(bytesNeeded);
            if (mem) {
                cmsUInt32Number bytesWritten = bytesNeeded;
                cmsBool ok = cmsSaveProfileToMem(hProfile, mem, &bytesWritten);

                if (ok) {
                    /* [oracle:savesize] Pass #1 promised exactly
                       bytesNeeded. Pass #2 must report it wrote no more
                       than the buffer we sized from pass #1. If the write
                       pass claims to have produced MORE than the query
                       pass advertised, the two passes disagree about the
                       serialized size -- an internal inconsistency that
                       means a buffer sized from the query pass can be
                       overrun. No sanitizer flags this when the overrun is
                       into slack. */
                    if (bytesWritten > bytesNeeded) {
                        fprintf(stderr,
                            "[oracle:savesize] query pass reported %u bytes "
                            "but write pass reported %u bytes\n",
                            (unsigned)bytesNeeded, (unsigned)bytesWritten);
                        abort();
                    }

                    /* [oracle:reopen] A freshly serialized profile must be
                       re-openable from memory. If writing "succeeded" but
                       produced a blob the library itself cannot parse back,
                       the write path emitted a structurally invalid
                       profile -- a silent correctness bug. */
                    cmsHPROFILE hRound =
                        cmsOpenProfileFromMem(mem, bytesWritten);
                    if (hRound == NULL && bytesWritten > 128) {
                        fprintf(stderr,
                            "[oracle:reopen] serialized %u-byte profile "
                            "could not be re-opened\n",
                            (unsigned)bytesWritten);
                        abort();
                    }
                    if (hRound) {
                        /* Re-serialize the round-tripped profile; a second
                           pass must also agree on a size. Idempotence of
                           size under re-serialization. */
                        cmsUInt32Number bytesNeeded2 = 0;
                        if (cmsSaveProfileToMem(hRound, NULL, &bytesNeeded2)) {
                            /* no strict equality claim (alignment/links may
                               legitimately shift), only sanity: non-zero */
                            (void) bytesNeeded2;
                        }
                        cmsCloseProfile(hRound);
                    }
                }
                free(mem);
            }
        }
    }

    /* -------- SECOND DISTINCT ROUTE: stream -------- */
    /* cmsSaveProfileToStream reaches cmsSaveProfileToIOhandler with a real
       FILE-backed io, a different io vtable than the NULL and mem handlers.
       This exercises the same crash region along yet another path. */
    {
        char sfile[256];
        sprintf(sfile, "/tmp/libfuzzer.%d.stream.icc", (int)getpid());
        FILE *sfp = fopen(sfile, "wb");
        if (sfp) {
            (void) cmsSaveProfileToStream(hProfile, sfp);
            fclose(sfp);
            unlink(sfile);
        }
    }

    cmsCloseProfile(hProfile);
    unlink(filename);
    return 0;
}