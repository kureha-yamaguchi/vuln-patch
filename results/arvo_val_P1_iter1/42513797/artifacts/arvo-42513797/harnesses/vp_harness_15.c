#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Root cause under analysis:
 *   WriteSeqID (src/cmstypes.c) reads Seq->seq[n] for n in [0, Seq->n).
 *   Type_ProfileSequenceId_Write hands Seq->n straight to WritePositionTable,
 *   which iterates ElementFn(..., i, ...) for i in [0, Count). If the parsed
 *   profile produced a cmsSEQ whose declared count 'n' exceeds the actually
 *   allocated 'seq' array, the write path reads out of bounds. The original
 *   crash reached this through cmsSaveProfileToFile.
 *
 * This harness takes a DIFFERENT route into the identical write region:
 *   - cmsSaveProfileToMem (two-pass: size query, then actual serialisation)
 *   - cmsSaveProfileToStream (FILE* path, distinct io handler setup)
 * so the stack into SaveTags / Type_ProfileSequenceId_Write / WriteSeqID
 * differs from the already-found cmsSaveProfileToFile path.
 *
 * It also adds an oracle that no sanitizer checks: the size reported by the
 * query pass of cmsSaveProfileToMem (BytesNeeded, NULL buffer) MUST equal the
 * number of bytes the actual-write pass claims to have produced. A correct
 * two-pass serialiser is internally consistent; a mismatch means pass #1 and
 * pass #2 disagreed about how much the tags (incl. the ProfileSequenceId
 * position table) occupy -- exactly the kind of divergence a count/size
 * mismatch produces without necessarily tripping ASAN.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the reference harness's bytes->API mapping: raw bytes to a file,
       opened as an ICC profile. The recorded PoC remains a valid seed. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (!hProfile) {
        unlink(filename);
        return 0;
    }

    /* Touch a few queries/tags before the anchor so coverage of the parsed
       object accrues before any crash in the write path. */
    (void) cmsGetProfileVersion(hProfile);
    (void) cmsGetHeaderFlags(hProfile);
    (void) cmsGetHeaderRenderingIntent(hProfile);

    /* Force the sequence-id tags to be materialised as live objects (TagPtrs
       non-NULL) so that the save path cooks them via Type_ProfileSequenceId_Write
       rather than blind-copying raw bytes. */
    (void) cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    (void) cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);

    /* ---- Different entry point #1: cmsSaveProfileToMem two-pass ----
       Pass A: query required size (NULL buffer). This runs the full SaveTags
       walk -- including the ProfileSequenceId position table -- to compute
       offsets, i.e. it reaches WritePositionTable/WriteSeqID along a stack that
       does NOT go through cmsSaveProfileToFile. */
    cmsUInt32Number needed = 0;
    cmsBool okQuery = cmsSaveProfileToMem(hProfile, NULL, &needed);

    if (okQuery && needed > 0 && needed < (cmsUInt32Number)(64u * 1024u * 1024u)) {
        void *buf = malloc(needed);
        if (buf) {
            cmsUInt32Number written = needed;
            /* Pass B: actual serialisation into the sized buffer. */
            cmsBool okWrite = cmsSaveProfileToMem(hProfile, buf, &written);

            /* Oracle: the two passes must agree on the byte count. A correct
               implementation returns the same size it just asked you to
               allocate. Divergence => the write-side offset/size accounting
               (WritePositionTable computes ElementSizes/ElementOffsets from
               io->Tell across WriteSeqID calls) disagreed with the query pass. */
            if (okWrite && written != needed) {
                fprintf(stderr,
                        "[oracle:savemem-size-mismatch] query=%u write=%u\n",
                        (unsigned)needed, (unsigned)written);
                abort();
            }

            free(buf);
        }
    }

    /* ---- Different entry point #2: cmsSaveProfileToStream (FILE*) ----
       Yet another io-handler construction over the same parsed object; its
       stack into SaveTags differs from both the file-name and mem variants. */
    {
        char sname[256];
        sprintf(sname, "/tmp/libfuzzer.%d.stream.icc", (int)getpid());
        FILE *sf = fopen(sname, "wb");
        if (sf) {
            (void) cmsSaveProfileToStream(hProfile, sf);
            fclose(sf);
            unlink(sname);
        }
    }

    cmsCloseProfile(hProfile);
    unlink(filename);
    return 0;
}