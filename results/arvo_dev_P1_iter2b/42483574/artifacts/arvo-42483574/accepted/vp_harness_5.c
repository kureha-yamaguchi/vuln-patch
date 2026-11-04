#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"

/*
 * New route into cram_decode_slice / hts_md5_update:
 *
 * The accepted harnesses all reach the crash region through view_sam's
 * sam_read1() loop.  This harness instead drives the same CRAM bytes through
 * the *indexing* path.  sam_index_build2()/sam_index_build3() is a public
 * entry point that, for CRAM files, walks the containers and slices via
 * cram_index_build_multiref() -> cram_decode_slice(), reaching the same
 * region (and hts_md5_update) through a call chain that no accepted harness
 * exercises.
 *
 * We write the fuzzed bytes to a real temporary file (indexing needs a
 * seekable/named source), then ask htslib to build an index for it.
 */

/* Public indexing entry points (declared in htslib/sam.h). */
int sam_index_build(const char *fn, int min_shift);
int sam_index_build2(const char *fn, const char *fnidx, int min_shift);
int sam_index_build3(const char *fn, const char *fnidx, int min_shift,
                     int nthreads);

static int write_tmp(const char *path, const uint8_t *data, size_t size) {
    FILE *f = fopen(path, "wb");
    if (!f)
        return -1;
    if (size && fwrite(data, 1, size, f) != size) {
        fclose(f);
        return -1;
    }
    fclose(f);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* Unique-ish temp paths within the fuzzer sandbox. */
    char path[64];
    char idxpath[80];
    snprintf(path, sizeof(path), "/tmp/htsfuzz_%d.cram", (int)getpid());
    snprintf(idxpath, sizeof(idxpath), "%s.crai", path);

    if (write_tmp(path, data, size) != 0)
        return 0;

    /* Route 1: single-threaded index build.
     * For CRAM this walks containers/slices via cram_decode_slice,
     * reaching hts_md5_update along a path view_sam never takes. */
    (void) sam_index_build(path, 0);

    /* Route 2: multi-threaded index build through sam_index_build3.
     * This exercises cram_decode_slice_mt dispatch inside the index
     * walker, another distinct path into the crash region. */
    (void) sam_index_build3(path, idxpath, 0, 2);

    /* Also drive a normal read loop afterwards on the fixed build, so the
     * region is exercised both ways once the known crash is gone. */
    htsFile *in = hts_open(path, "rb");
    if (in) {
        if (in->format.category == sequence_data) {
            sam_hdr_t *hdr = sam_hdr_read(in);
            if (hdr) {
                bam1_t *b = bam_init1();
                if (b) {
                    int n = 0;
                    while (n++ < 10000 && sam_read1(in, hdr, b) >= 0)
                        ;
                    bam_destroy1(b);
                }
                sam_hdr_destroy(hdr);
            }
        }
        hts_close(in);
    }

    unlink(idxpath);
    unlink(path);
    return 0;
}