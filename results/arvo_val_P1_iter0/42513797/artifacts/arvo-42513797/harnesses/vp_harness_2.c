/* Sibling-bug harness for lcms2 profile SAVE path.
 *
 * Root cause (from crash report): the profile WRITE routines
 * (SaveTags -> Type_ProfileSequenceId_Write -> WritePositionTable ->
 *  WriteSeqID) trust the in-memory tag structures that were produced by
 * the READ routines. A malformed profile can produce a cmsSEQ whose
 * declared count (Seq->n) does not match the actually-allocated seq[]
 * array, so WritePositionTable iterates Count times and WriteSeqID reads
 * past the end of seq[] (heap-buffer-overflow READ of size 8).
 *
 * The reference harness only reached the save path via a hard-coded
 * "random.icc" write that it ignored. Here we deliberately drive the
 * parsed profile through ALL the public save entry points
 * (cmsSaveProfileToFile / ToStream / ToMem) so the fuzzer can explore
 * every route into cmsSaveProfileToIOhandler -> SaveTags and hit the
 * vulnerable write callbacks along a path the fix may not have hardened.
 *
 * Metamorphic oracle: cmsSaveProfileToMem is idempotent in its size
 * query. Calling it with MemPtr==NULL must return the exact number of
 * bytes that a subsequent call with a real buffer writes. If the two
 * disagree, the save path computed inconsistent sizes between pass #1
 * (offset computation) and pass #2 (actual write) — the very kind of
 * desync that underlies the WritePositionTable overflow.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "lcms2.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: write the raw
     * fuzz input to a temp file and open it as an ICC profile. No
     * re-encoding, no length prefix -- the recorded PoC stays valid. */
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

    /* Touch a few tags so lazily-read structures (including sequence/MLU
     * tags) get materialised into the in-memory form the save path
     * will later walk. */
    cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);
    cmsReadTag(hProfile, cmsSigProfileSequenceDescTag);
    cmsReadTag(hProfile, cmsSigGamutTag);
    cmsReadTag(hProfile, cmsSigAToB0Tag);

    /* --- Route 1: save-to-memory, size query then real write ---
     * This drives cmsSaveProfileToMem -> cmsSaveProfileToIOhandler ->
     * SaveTags (both passes) without touching the filesystem. */
    cmsUInt32Number needed = 0;
    if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 &&
        needed < (64u * 1024u * 1024u)) {

        void *buf = malloc(needed);
        if (buf) {
            cmsUInt32Number written = needed;
            if (cmsSaveProfileToMem(hProfile, buf, &written)) {
                /* Metamorphic oracle: the size reported by the query
                 * pass must match what the write pass consumed. A
                 * mismatch means the two SaveTags passes disagreed about
                 * layout -- the same class of desync that lets
                 * WritePositionTable/WriteSeqID walk off the array. */
                if (written != needed) {
                    fprintf(stderr,
                        "[oracle:save_mem_size] query=%u write=%u disagree\n",
                        (unsigned)needed, (unsigned)written);
                    free(buf);
                    cmsCloseProfile(hProfile);
                    unlink(filename);
                    abort();
                }
            }
            free(buf);
        }
    }

    /* --- Route 2: save-to-file ---
     * Exact crash path from the report: cmsSaveProfileToFile ->
     * cmsSaveProfileToIOhandler -> SaveTags -> ... -> WriteSeqID. */
    {
        char outname[256];
        sprintf(outname, "/tmp/libfuzzer.out.%d.icc", (int)getpid());
        cmsSaveProfileToFile(hProfile, outname);
        unlink(outname);
    }

    /* --- Route 3: save-to-stream ---
     * Sibling entry point into the same cmsSaveProfileToIOhandler. */
    {
        char streamname[256];
        sprintf(streamname, "/tmp/libfuzzer.stream.%d.icc", (int)getpid());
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