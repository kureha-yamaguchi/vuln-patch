#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Root cause under study:
 *   Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID
 * The writer trusts Seq->n (the "table count") and iterates Seq->seq[n]
 * for n in [0, Seq->n). WriteSeqID reads Seq->seq[n].ProfileID.ID8 and
 * Seq->seq[n].Description. The crash is a heap-buffer-overflow READ:
 * the parsed cmsSEQ claims more entries (Seq->n) than its seq[] array
 * actually contains, so the write pass walks off the allocation.
 *
 * The already-known crash is reached through cmsSaveProfileToFile. To add
 * NEW evidence this harness:
 *   - EXPLORES the parsed object first (version query, raw-tag probing,
 *     tag reads of several sequence-bearing tags) so coverage is recorded
 *     before any save,
 *   - ANCHORS the save-pass root cause through the *memory* and *stream*
 *     entry points (cmsSaveProfileToMem, cmsSaveProfileToStream) rather
 *     than cmsSaveProfileToFile, so the innermost fault frame is reached
 *     along a DIFFERENT entry path into cmsSaveProfileToIOhandler,
 *   - adds a tagged [oracle:seq_count] metamorphic check: a correct
 *     round-trip of a profile that saves successfully must reproduce a
 *     ProfileSequenceId tag whose element count matches the original.
 *
 * Nothing re-implements the API; (data,size) are fed verbatim as an ICC
 * profile exactly as the reference harness does, keeping the PoC valid.
 */

static void explore_tags(cmsHPROFILE h)
{
    if (!h) return;

    /* Version query drives cmsGetProfileVersion (depth-1 target). */
    volatile cmsFloat64Number ver = cmsGetProfileVersion(h);
    (void)ver;

    /* Probe raw-tag path (size discovery then bounded read). */
    char small[8];
    cmsReadRawTag(h, cmsSigProfileSequenceIdTag, NULL, 0);
    cmsReadRawTag(h, cmsSigProfileSequenceIdTag, small, (cmsUInt32Number)sizeof(small));
    cmsReadRawTag(h, cmsSigProfileSequenceDescTag, NULL, 0);
    cmsReadRawTag(h, cmsSigProfileSequenceDescTag, small, (cmsUInt32Number)sizeof(small));

    /* Force cooked parse of the sequence-bearing tags so a cmsSEQ object
       is materialised before we ever try to write it back out. */
    cmsReadTag(h, cmsSigProfileSequenceIdTag);
    cmsReadTag(h, cmsSigProfileSequenceDescTag);

    /* A few unrelated tag reads to widen pre-save coverage. */
    cmsReadTag(h, cmsSigGamutTag);
    cmsReadTag(h, cmsSigAToB0Tag);
    cmsReadTag(h, cmsSigBToA0Tag);
}

/* Count the number of sequence entries the library reports for a profile,
   or -1 if the tag is absent / unreadable. */
static long seq_count(cmsHPROFILE h)
{
    if (!h) return -1;
    cmsSEQ* seq = (cmsSEQ*) cmsReadTag(h, cmsSigProfileSequenceIdTag);
    if (!seq) {
        seq = (cmsSEQ*) cmsReadTag(h, cmsSigProfileSequenceDescTag);
        if (!seq) return -1;
    }
    return (long) seq->n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* Open the profile straight from memory (same bytes as the PoC, no
       re-encoding). This keeps the recorded seed valid while avoiding the
       file-based entry path the earlier harness used. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem((const void*) data,
                                                 (cmsUInt32Number) size);
    if (!hProfile)
        return 0;

    /* EXPLORE first: record coverage of the parse/read side. */
    explore_tags(hProfile);

    long n_before = seq_count(hProfile);

    /* ANCHOR via cmsSaveProfileToMem: this routes through
       cmsSaveProfileToIOhandler -> SaveTags -> Type_ProfileSequenceId_Write
       -> WritePositionTable -> WriteSeqID along a DIFFERENT entry than
       cmsSaveProfileToFile. First call sizes the buffer. */
    cmsUInt32Number needed = 0;
    cmsBool sized = cmsSaveProfileToMem(hProfile, NULL, &needed);

    if (sized && needed > 0 && needed < (64u * 1024u * 1024u)) {
        void* buf = malloc(needed);
        if (buf) {
            cmsUInt32Number got = needed;
            cmsBool saved = cmsSaveProfileToMem(hProfile, buf, &got);

            if (saved && got > 0 && got <= needed) {
                /* Metamorphic round-trip: re-open the just-written profile
                   and compare the sequence element count. A correct writer
                   must emit exactly as many entries as it was told to, and
                   a correct reader must recover them. Any mismatch here is
                   a silent corruption no sanitizer flags. */
                cmsHPROFILE hRound = cmsOpenProfileFromMem(buf, got);
                if (hRound) {
                    long n_after = seq_count(hRound);
                    if (n_before >= 0 && n_after >= 0 && n_before != n_after) {
                        fprintf(stderr,
                            "[oracle:seq_count] ProfileSequenceId element "
                            "count changed across save/reload: before=%ld "
                            "after=%ld\n", n_before, n_after);
                        abort();
                    }
                    cmsCloseProfile(hRound);
                }
            }
            free(buf);
        }
    }

    /* Also exercise the stream entry point (yet another route into
       cmsSaveProfileToIOhandler) to broaden the reachable region. */
    {
        FILE* devnull = fopen("/dev/null", "wb");
        if (devnull) {
            cmsSaveProfileToStream(hProfile, devnull);
            fclose(devnull);
        }
    }

    cmsCloseProfile(hProfile);
    return 0;
}