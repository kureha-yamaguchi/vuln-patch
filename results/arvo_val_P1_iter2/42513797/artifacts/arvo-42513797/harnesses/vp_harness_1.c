#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Root cause under analysis:
 *   WriteSeqID (src/cmstypes.c:3506) reads Seq->seq[n] where the serialized
 *   ProfileSequenceId table count (Seq->n) is driven straight into
 *   WritePositionTable's Count loop. If the parsed cmsSEQ structure has an
 *   'n' larger than the actually-allocated seq[] array, the write path
 *   indexes out of bounds. The crash was observed on the SAVE path
 *   (cmsSaveProfileToFile -> cmsSaveProfileToIOhandler -> SaveTags ->
 *   Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID).
 *
 * The reference harness barely touches the save path (it saves to a fixed
 * "random.icc" only after doing some reads). This harness takes the MOST
 * DIRECT route into the region: open the fuzzed profile, then immediately
 * re-serialize it through all three public save entry points
 * (cmsSaveProfileToFile, cmsSaveProfileToStream, cmsSaveProfileToMem), each
 * of which funnels through cmsSaveProfileToIOhandler -> SaveTags and thus
 * the whole tag-write call graph including the ProfileSequenceId writer.
 *
 * The bytes-to-API mapping is kept identical to the reference harness: the
 * raw (data,size) buffer is written verbatim to a file and parsed with
 * cmsOpenProfileFromFile, so the recorded PoC remains a valid seed.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Same byte mapping as the reference harness: dump raw input to disk and
     * let lcms parse it as an ICC profile. */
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

    /* Direct route #1: save to a file. This is the exact call chain from the
     * original crash report (cmsSaveProfileToFile). */
    {
        char outfile[256];
        sprintf(outfile, "/tmp/libfuzzer.%d.out.icc", (int)getpid());
        cmsSaveProfileToFile(hProfile, outfile);
        unlink(outfile);
    }

    /* Direct route #2: save to a stream. Different public entry point that
     * reaches the same cmsSaveProfileToIOhandler -> SaveTags path. */
    {
        char streamfile[256];
        sprintf(streamfile, "/tmp/libfuzzer.%d.stream.icc", (int)getpid());
        FILE *out = fopen(streamfile, "wb");
        if (out) {
            cmsSaveProfileToStream(hProfile, out);
            fclose(out);
            unlink(streamfile);
        }
    }

    /* Direct route #3: save to memory. First query size, then materialize.
     * This exercises cmsSaveProfileToIOhandler twice internally (the NULL /
     * memory handler two-pass sizing), hitting SaveTags again. */
    {
        cmsUInt32Number needed = 0;
        if (cmsSaveProfileToMem(hProfile, NULL, &needed) && needed > 0 &&
            needed < (64u * 1024u * 1024u)) {
            void *mem = malloc(needed);
            if (mem) {
                cmsUInt32Number sz = needed;
                cmsSaveProfileToMem(hProfile, mem, &sz);
                free(mem);
            }
        }
    }

    cmsCloseProfile(hProfile);
    unlink(filename);
    return 0;
}