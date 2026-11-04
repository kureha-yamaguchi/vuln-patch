#include <stdint.h>
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>

#include "lcms2.h"

/*
 * Root-cause probe for the heap-buffer-overflow in WriteSeqID /
 * WritePositionTable reached via cmsSaveProfileToIOhandler.
 *
 * The crash happens on the WRITE path: a profile is parsed from the
 * fuzzed ICC bytes, then serialised back out. During serialisation the
 * ProfileSequenceId tag's WritePositionTable iterates Seq->n elements and
 * WriteSeqID indexes Seq->seq[n] — an out-of-bounds read when the parsed
 * count and the actually allocated sequence array disagree.
 *
 * The reference harness only reaches cmsSaveProfileToFile. This harness
 * drives the SAME parsed state through the other public save entry points
 * (to-memory, to-stream, to-file) so the vulnerable write path is exercised
 * along routes the fix may not have hardened. Each save is independent on a
 * freshly-opened profile so one path's side effects don't mask another.
 */

static cmsHPROFILE OpenFromBytes(const uint8_t *data, size_t size) {
    return cmsOpenProfileFromMem((const void *)data, (cmsUInt32Number)size);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Route 1: save to memory (two-pass sizing then real write). */
    {
        cmsHPROFILE hProfile = OpenFromBytes(data, size);
        if (hProfile) {
            /* Touch a tag read like the reference harness to realise
               lazily-parsed structures before serialisation. */
            cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

            cmsUInt32Number bytesNeeded = 0;
            if (cmsSaveProfileToMem(hProfile, NULL, &bytesNeeded) &&
                bytesNeeded > 0) {
                void *mem = malloc(bytesNeeded);
                if (mem) {
                    cmsSaveProfileToMem(hProfile, mem, &bytesNeeded);
                    free(mem);
                }
            }
            cmsCloseProfile(hProfile);
        }
    }

    /* Route 2: save to a stdio stream. */
    {
        cmsHPROFILE hProfile = OpenFromBytes(data, size);
        if (hProfile) {
            cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

            char filename[256];
            sprintf(filename, "/tmp/libfuzzer.stream.%d.icc", getpid());
            FILE *fp = fopen(filename, "wb");
            if (fp) {
                cmsSaveProfileToStream(hProfile, fp);
                fclose(fp);
                unlink(filename);
            }
            cmsCloseProfile(hProfile);
        }
    }

    /* Route 3: save to file — the exact crash-report path, kept as anchor. */
    {
        cmsHPROFILE hProfile = OpenFromBytes(data, size);
        if (hProfile) {
            cmsReadTag(hProfile, cmsSigProfileSequenceIdTag);

            char filename[256];
            sprintf(filename, "/tmp/libfuzzer.file.%d.icc", getpid());
            cmsSaveProfileToFile(hProfile, filename);
            unlink(filename);

            cmsCloseProfile(hProfile);
        }
    }

    return 0;
}