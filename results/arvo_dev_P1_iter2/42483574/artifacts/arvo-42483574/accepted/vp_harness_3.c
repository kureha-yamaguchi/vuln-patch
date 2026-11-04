#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * Root-cause probe for the heap-buffer-overflow in cram_decode_slice ->
 * hts_md5_update (READ past end of a cram_read_block allocation).
 *
 * Anchor: identical bytes-to-API mapping as the reference harness
 * (hopen "mem:" + hts_hopen "rb" + sam_read1 loop), so the recorded
 * CRAM PoC remains a valid seed.
 *
 * New route: instead of driving the decode single-threaded, we enable
 * the thread pool via hts_set_opt(HTS_OPT_NTHREADS). This makes
 * cram_next_slice dispatch slices through hts_tpool_dispatch2 to
 * cram_decode_slice_thread, which then calls cram_decode_slice along a
 * path no accepted harness has taken. The same md5 read-overflow is
 * reachable there but through the multi-threaded dispatch frames.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    hts_set_log_level(HTS_LOG_OFF);

    /* Same byte->API mapping as the reference harness: an in-memory file. */
    uint8_t *copy = malloc(size);
    if (copy == NULL)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (in == NULL) {
        hclose(memfile);
        return 0;
    }

    /* Only interested in sequence data (BAM/CRAM/SAM). */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    /*
     * NEW ROUTE: turn on a small thread pool so the CRAM reader uses the
     * multi-threaded slice-decode dispatch (cram_decode_slice_thread ->
     * cram_decode_slice), rather than the single-threaded direct call.
     * This drives the same input through hts_tpool_dispatch2 /
     * hts_tpool_process_* which the accepted harnesses never exercise.
     *
     * Use the first carved byte to vary the thread count a little so the
     * fuzzer can explore both 1 extra thread and more.
     */
    int nthreads = 1 + (data[0] & 3); /* 1..4 */
    (void) hts_set_opt(in, HTS_OPT_NTHREADS, nthreads);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close(in);
        return 0;
    }

    /* Force header parse, as the reference harness does. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    /*
     * Drive decoding. In the multi-threaded configuration this routes each
     * slice through the thread pool, reaching cram_decode_slice (and its
     * md5 update over the decoded sequence/reference) via
     * cram_decode_slice_thread -- the anchored crash site, along a path
     * the single-threaded accepted harnesses did not take.
     */
    long n = 0;
    int ret;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        /* Touch the record's data so decoded content is actually consumed. */
        if (b->l_data < 0) {
            fprintf(stderr, "[oracle:bam_l_data] negative l_data after sam_read1\n");
            abort();
        }
        if (b->core.l_qseq < 0) {
            fprintf(stderr, "[oracle:bam_l_qseq] negative l_qseq after sam_read1\n");
            abort();
        }
        if (++n > 1000000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}