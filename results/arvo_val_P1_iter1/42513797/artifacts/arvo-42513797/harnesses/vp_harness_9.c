#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Root cause under study: the ICC writer path (cmsSaveProfileTo*) walks a
 * parsed-in profile's tags and re-serialises them. WriteSeqID /
 * WritePositionTable iterate Seq->n entries over Seq->seq[], but the count
 * (Seq->n) and the backing array can be made inconsistent by a malformed
 * input profile, so the write loop reads past the allocation.
 *
 * The already-found crash walks this via cmsSaveProfileToFile. To add new
 * evidence we drive the SAME parsed state (same bytes-to-API mapping as the
 * reference harness: raw ICC bytes written to a temp file and opened) through
 * a DIFFERENT writer entry point family — cmsSaveProfileToMem (two-pass:
 * size query then fill) and cmsSaveProfileToStream — so the stack reaching the
 * region differs. We also add a metamorphic oracle: the size reported by the
 * mem sizing pass must match the number of bytes actually produced by the
 * fill pass; a mismatch (which no sanitizer flags) indicates the writer's
 * two passes disagree about the serialised layout.
 */

static void explore_before_anchor(cmsHPROFILE hProfile) {
    /* Query-only / parse-only calls that touch the same object, reached
       before any writer call so coverage is credited even on the vulnerable
       build where the writer path crashes immediately. */
    char buf[64];

    (void) cmsGetProfileVersion(hProfile);
    (void) cmsGetProfileContextID(hProfile);

    /* Touch some tags to force materialisation of parsed structures. */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigProfileDescriptionTag);
    cmsReadTag(hProfile, cmsSigAToB0Tag);
    cmsReadTag(hProfile, cmsSigGamutTag);

    cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, buf, sizeof(buf));
    cmsReadRawTag(hProfile, cmsSigProfileSequenceIdTag, NULL, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the reference harness's bytes-to-API mapping exactly: raw bytes
       are an ICC profile opened from a temp file. */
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

    /* EXPLORE first: queries/reads on the parsed object. */
    explore_before_anchor(hProfile);

    /*
     * ANCHOR via a DIFFERENT writer entry point than the known crash
     * (which used cmsSaveProfileToFile). Use the memory serialiser, which
     * performs an explicit sizing pass followed by a fill pass. This routes
     * the same parsed state into SaveTags -> Type_ProfileSequenceId_Write ->
     * WritePositionTable -> WriteSeqID along a distinct call stack.
     */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0) {

        void *mem = malloc(needed);
        if (mem) {
            cmsUInt32Number got = needed;
            if (cmsSaveProfileToMem(hProfile, mem, &got)) {
                /* ----------------------------------------------------------
                 * Metamorphic oracle: the sizing pass and the fill pass must
                 * agree on the serialised length. If they disagree the writer
                 * produced an inconsistent layout between its two passes -- a
                 * correctness bug no sanitizer reports.
                 * -------------------------------------------------------- */
                if (got != needed) {
                    fprintf(stderr,
                        "[oracle:mem-size-mismatch] sizing pass reported %u "
                        "but fill pass produced %u\n",
                        (unsigned) needed, (unsigned) got);
                    abort();
                }
            }
            free(mem);
        }
    }

    /*
     * Second anchor: the stream serialiser. Re-driving the same object through
     * yet another entry point exercises re-entrant serialisation of the same
     * parsed tags (a second write pass over the same Seq structure).
     */
    {
        char streamname[256];
        sprintf(streamname, "/tmp/libfuzzer.%d.stream.icc", getpid());
        FILE *sf = fopen(streamname, "wb");
        if (sf) {
            cmsSaveProfileToStream(hProfile, sf);
            fclose(sf);
            unlink(streamname);
        }
    }

    cmsCloseProfile(hProfile);
    unlink(filename);
    return 0;
}