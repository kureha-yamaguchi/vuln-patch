#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "lcms2.h"

/* Variant-analysis harness for the WriteSeqID / WritePositionTable heap-overflow
 * in the profile-save path. We open the fuzzed profile from a FILE (preserving
 * the reference harness's raw byte->file->cmsOpen mapping that the recorded PoC
 * was shaped for), then drive the SAME parsed state into the save region through
 * public entry points no accepted harness exercises from a file-opened profile:
 *   - cmsSaveProfileToIOhandler(hProfile, NULL)  (pass #1 only: offsets/SaveTags)
 *   - cmsSaveProfileToStream(hProfile, FILE*)
 * Both run SaveTags -> Type_ProfileSequenceId_Write -> WritePositionTable ->
 * WriteSeqID, the crash region. Driving the profile sequence tag's write path is
 * the root cause: WriteSeqID indexes Seq->seq[n] for n in [0, Seq->n) where Seq->n
 * came from an untrusted LUT/pipeline allocation, so a mismatched count overruns.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Same byte-to-API mapping as the reference harness: raw bytes -> file -> open. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_sib.%d.icc", (int)getpid());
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

    /* Touch the version getter used by SaveTags so the parsed header state is live. */
    (void) cmsGetProfileVersion(hProfile);

    /* Force materialisation of tags (including the profile-sequence-id tag) so the
     * write path has cooked structures to serialise. Reading the sequence tag in
     * particular populates the cmsSEQ that WriteSeqID will walk. */
    (void) cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    (void) cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    (void) cmsReadTag(hProfile, cmsSigAToB0Tag);

    /* Route 1: pass-1 save with a NULL iohandler. This runs _cmsWriteHeader +
     * SaveTags (computing offsets) over the real tag set, reaching
     * Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID without any
     * on-disk output. A different public entry point than the accepted set uses. */
    (void) cmsSaveProfileToIOhandler(hProfile, NULL);

    /* Route 2: full save to a stdio stream (distinct public entry, two SaveTags
     * passes). Drives the same region a second way so a fix that only hardened the
     * file path still sees traffic here. */
    char outname[256];
    sprintf(outname, "/tmp/libfuzzer_sib_out.%d.icc", (int)getpid());
    FILE *out = fopen(outname, "wb");
    if (out) {
        (void) cmsSaveProfileToStream(hProfile, out);
        fclose(out);
        unlink(outname);
    }

    /* Route 3: save to memory (size-query then real write) — another public
     * serialiser into the same SaveTags region. */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 && needed < (64u * 1024u * 1024u)) {
        void *mem = malloc(needed);
        if (mem) {
            (void) cmsSaveProfileToMem(hProfile, mem, &needed);
            free(mem);
        }
    }

    cmsCloseProfile(hProfile);
    unlink(filename);
    return 0;
}