#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Sibling-bug harness for the lcms2 profile-save path.
 *
 * Root cause under study: the profile-save pipeline (SaveTags ->
 * Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID) trusts the
 * tag's declared element count ("Seq->n") when iterating over "Seq->seq[n]",
 * without validating that the in-memory object really owns that many entries.
 * A ProfileSequenceDesc (or similar) decoded from a hostile profile can claim a
 * count larger than the array actually allocated, so the writer walks off the
 * end of the heap block that Type_LUT8_Read / parsers produced.
 *
 * The already-found crash is a double-free reached through cmsSaveProfileToFile
 * ("random.icc") after a generic read.  To add NEW evidence we:
 *
 *   1. EXPLORE first: read a batch of tags, query MLU text, read the
 *      ProfileSequenceDesc / ProfileSequenceId objects, inspect version and
 *      context -- driving many of the depth-1..3 helper functions BEFORE any
 *      save call runs, so this coverage is recorded even on the vulnerable
 *      build where the save crashes immediately.
 *
 *   2. ANCHOR through a DIFFERENT save entry point: cmsSaveProfileToMem (the
 *      two-pass NULL-sizing form) and cmsSaveProfileToStream, instead of
 *      cmsSaveProfileToFile.  Same region (SaveTags / WritePositionTable /
 *      WriteSeqID) but a different stack to the fault, and the mem path never
 *      touches the on-disk "random.icc" that the prior double-free involved.
 *
 *   3. ORACLE: round-trip relation.  cmsSaveProfileToMem with MemPtr==NULL must
 *      report a byte count; a second call with a buffer of exactly that size
 *      must succeed and must not report a DIFFERENT required size.  A correct
 *      implementation is deterministic across the two passes of the same
 *      profile.  Any disagreement is a writer-side inconsistency that no
 *      sanitizer flags.
 */

static void explore(cmsHPROFILE h)
{
    if (!h) return;

    /* version / context -- depth-1 helpers */
    (void) cmsGetProfileVersion(h);
    (void) cmsGetProfileContextID(h);

    /* Walk every tag so a wide variety of type readers run before we save. */
    cmsUInt32Number tc = cmsGetTagCount(h);
    if (tc > 4096) tc = 4096;
    for (cmsUInt32Number i = 0; i < tc; i++) {
        cmsTagSignature sig = cmsGetTagSignature(h, i);
        if (sig == 0) continue;

        /* RAW read exercises the copy path in SaveTags later. */
        char small[8];
        cmsReadRawTag(h, sig, small, sizeof(small));
        cmsReadRawTag(h, sig, NULL, 0);

        /* Cooked read materialises the in-memory object (cmsSEQ etc.). */
        void* obj = cmsReadTag(h, sig);

        /* If it's an MLU, pull text out -- drives cmsMLUgetASCII/Wide. */
        if (obj) {
            char txt[64];
            cmsMLUgetASCII((const cmsMLU*)obj, "en", "US", txt, sizeof(txt));
        }
    }

    /* Specific tags implicated in the region's writer path. */
    cmsReadTag(h, cmsSigProfileSequenceDescTag);
    cmsReadTag(h, cmsSigProfileSequenceIdTag);
    cmsReadTag(h, cmsSigGamutTag);
    cmsReadTag(h, cmsSigAToB0Tag);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the reference harness's bytes-to-API mapping: raw ICC in a file. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.icc", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    cmsHPROFILE hProfile = cmsOpenProfileFromFile(filename, "r");
    if (hProfile) {

        /* ---- EXPLORE before anchoring so coverage is recorded pre-crash ---- */
        explore(hProfile);

        /* ---- ANCHOR via cmsSaveProfileToMem (different entry / stack) ----
         * Pass 1: NULL buffer -> ask how many bytes are needed.  This already
         * runs the full SaveTags/WritePositionTable/WriteSeqID writer path. */
        cmsUInt32Number need1 = 0;
        cmsBool ok1 = cmsSaveProfileToMem(hProfile, NULL, &need1);

        if (ok1 && need1 > 0 && need1 < (cmsUInt32Number)(64u * 1024u * 1024u)) {
            void* buf = malloc(need1);
            if (buf) {
                cmsUInt32Number need2 = need1;
                cmsBool ok2 = cmsSaveProfileToMem(hProfile, buf, &need2);

                /* ---- ORACLE: two passes of the same profile must agree ---- */
                if (ok2 && need2 != need1) {
                    fprintf(stderr,
                        "[oracle:save-mem-size-disagree] sizing pass=%u write pass=%u\n",
                        (unsigned)need1, (unsigned)need2);
                    abort();
                }
                free(buf);
            }
        }

        /* ---- Also route the same object through the stream entry point ----
         * (/dev/null so we never create the on-disk file involved in the
         * already-known double-free). */
        FILE* devnull = fopen("/dev/null", "wb");
        if (devnull) {
            cmsSaveProfileToStream(hProfile, devnull);
            fclose(devnull);
        }

        cmsCloseProfile(hProfile);
    }

    unlink(filename);
    return 0;
}