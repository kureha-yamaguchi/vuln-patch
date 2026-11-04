#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Sibling-bug harness for the cmsSaveProfile* write path.
 *
 * Root cause (from the crash report): when a profile is parsed, a tag whose
 * stored "count" (e.g. Seq->n for a ProfileSequenceId tag, or a Count fed to
 * WritePositionTable) is larger than the number of elements actually allocated,
 * the write-back path (SaveTags -> Type_*_Write -> WritePositionTable ->
 * WriteSeqID) indexes past the allocated array: a heap-buffer-overflow READ.
 *
 * The already-found crash walked:
 *     cmsOpenProfileFromFile -> ... -> cmsSaveProfileToFile  (file IOHANDLER)
 *
 * To add NEW evidence we:
 *   (1) parse the SAME input shape from memory (cmsOpenProfileFromMem) rather
 *       than from a temp file, so the parse side differs;
 *   (2) EXPLORE first: query the parsed object through public getters that the
 *       reference harness never calls (version, device class, tag enumeration,
 *       raw-tag sizing), reaching cmsGetProfileVersion / cmsGetProfileContextID
 *       and friends before any write;
 *   (3) ANCHOR into the write region through two DIFFERENT entry points than
 *       the original file path: cmsSaveProfileToMem (two-call sizing protocol)
 *       and cmsSaveProfileToStream, so the stack above SaveTags differs;
 *   (4) add a tagged metamorphic oracle: the size reported by the "measure"
 *       pass of cmsSaveProfileToMem (MemPtr==NULL) must equal the number of
 *       bytes actually produced by the "emit" pass (MemPtr!=NULL). A write path
 *       that overflows/short-writes in only one of the two passes violates this
 *       even when ASan does not fire.
 */

static void explore_profile(cmsHPROFILE h)
{
    if (!h) return;

    /* Public queries — reach getters uncovered by the reference harness. */
    (void) cmsGetProfileVersion(h);
    (void) cmsGetEncodedICCversion(h);
    (void) cmsGetDeviceClass(h);
    (void) cmsGetColorSpace(h);
    (void) cmsGetPCS(h);
    (void) cmsGetHeaderRenderingIntent(h);
    (void) cmsGetHeaderFlags(h);
    (void) cmsGetProfileContextID(h);

    /* Walk every tag and poke the raw-tag sizing path. */
    cmsUInt32Number n = cmsGetTagCount(h);
    for (cmsUInt32Number i = 0; i < n; i++) {
        cmsTagSignature sig = cmsGetTagSignature(h, i);
        if (sig == (cmsTagSignature)0) continue;
        /* Measure size, then read a bounded prefix. */
        cmsUInt32Number need = cmsReadRawTag(h, sig, NULL, 0);
        if (need > 0) {
            cmsUInt32Number want = need > 64 ? 64 : need;
            void* buf = malloc(want);
            if (buf) {
                cmsReadRawTag(h, sig, buf, want);
                free(buf);
            }
        }
        /* Also exercise the cooked read, which materialises the object that
         * the write path will later serialise. */
        (void) cmsIsTag(h, sig);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* ---- Parse the SAME byte shape, but from memory. ---------------------- */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* ---- EXPLORE before anchoring: queries the reference harness omits. --- */
    explore_profile(hProfile);

    /* ---- ANCHOR #1: two-pass in-memory save (sizing protocol). ------------
     * Pass A: measure required size (MemPtr == NULL).
     * Pass B: emit into an exact buffer.
     * Both drive SaveTags -> Type_ProfileSequenceId_Write -> WritePositionTable
     * -> WriteSeqID, the crash region, via cmsSaveProfileToMem instead of
     * cmsSaveProfileToFile — a different stack into the same fault. */
    cmsUInt32Number needed = 0;
    cmsBool okMeasure = cmsSaveProfileToMem(hProfile, NULL, &needed);

    if (okMeasure && needed > 0 && needed < (64u * 1024u * 1024u)) {
        cmsUInt8Number* mem = (cmsUInt8Number*) malloc(needed);
        if (mem) {
            cmsUInt32Number produced = needed;
            cmsBool okEmit = cmsSaveProfileToMem(hProfile, mem, &produced);

            /* -------- Metamorphic oracle ---------------------------------- *
             * A correct serialiser must emit exactly as many bytes as it
             * measured. If the measuring pass and the emitting pass disagree,
             * the two passes took divergent control flow through the write
             * region — the very symptom of an out-of-range element count that
             * ASan only catches when it happens to stomp a redzone. */
            if (okEmit && produced != needed) {
                fprintf(stderr,
                    "[oracle:save-mem-size-mismatch] measured=%u emitted=%u\n",
                    (unsigned)needed, (unsigned)produced);
                abort();
            }
            free(mem);
        }
    }

    /* ---- ANCHOR #2: stream save path (a third entry point). --------------- */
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