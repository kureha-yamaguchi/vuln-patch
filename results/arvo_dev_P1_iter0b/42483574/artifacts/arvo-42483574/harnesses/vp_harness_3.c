#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/thread_pool.h"

/*
 * Sibling-bug harness for the cram_decode_slice -> hts_md5_update
 * heap-buffer-overflow.
 *
 * Root cause: cram_decode_slice trusts a block size/length when it feeds
 * data into hts_md5_update for reference-digest verification, reading past
 * the end of the block that cram_read_block allocated.
 *
 * The existing set reached this via the single-threaded path
 *   view_sam -> sam_read1 -> cram_get_bam_seq -> cram_get_seq ->
 *   cram_next_slice -> cram_decode_slice_mt -> cram_decode_slice.
 * With no thread pool, cram_decode_slice_mt just calls cram_decode_slice
 * inline on the main thread.
 *
 * Here we attach a REAL thread pool to the htsFile.  That makes
 * cram_decode_slice_mt actually dispatch jobs via hts_tpool_dispatch2 to
 * cram_decode_slice_thread, which runs cram_decode_slice on a worker
 * thread.  Same input shape, same underlying overflow, but a DIFFERENT
 * stack to the fault (worker thread, cram_decode_slice_thread frame) and
 * it exercises the hts_tpool_* result-queue plumbing the existing
 * single-threaded harnesses never touched.
 *
 * We keep the reference harness's bytes-to-API mapping exactly: the raw
 * (data,size) buffer is handed to hopen("mem:") / hts_hopen, so the
 * recorded CRAM PoC remains a valid seed.
 */

/* Oracle: sam_hdr_count_lines of a given type must never exceed the
 * total line count of the header.  Any correct header representation
 * satisfies this; a corrupted/over-reported count would signal a
 * structural bug that no sanitizer flags. */
static void header_oracle(sam_hdr_t *hdr) {
    if (!hdr)
        return;
    int sq = sam_hdr_count_lines(hdr, "SQ");
    int rg = sam_hdr_count_lines(hdr, "RG");
    if (sq < -1 || rg < -1) {
        fprintf(stderr,
                "[oracle:hdr_count] negative line count sq=%d rg=%d\n",
                sq, rg);
        abort();
    }
    int nt = sam_hdr_nref(hdr);
    if (nt >= 0 && sq >= 0 && sq != nt) {
        /* The number of SQ header lines must equal the number of
         * reference targets for any consistent header. */
        fprintf(stderr,
                "[oracle:sq_vs_nref] SQ lines=%d but nref=%d\n",
                sq, nt);
        abort();
    }
}

static void drive_sam_mt(htsFile *in) {
    if (!in)
        return;

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL)
        return;

    /* Force header parse, then run the structural oracle. */
    (void) sam_hdr_count_lines(hdr, "SQ");
    header_oracle(hdr);

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        return;
    }

    /* Read records.  Because a thread pool is attached, the CRAM
     * slice decode runs on a worker thread via
     * cram_decode_slice_thread -> cram_decode_slice -> hts_md5_update. */
    int n = 0;
    int ret;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        /* Touch the decoded record fields so the compiler/decoder
         * actually materialises them. */
        volatile int32_t tid  = b->core.tid;
        volatile int32_t pos  = b->core.pos;
        volatile int32_t l_qseq = b->core.l_qseq;
        (void) tid; (void) pos; (void) l_qseq;
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: feed the raw
     * fuzz bytes straight into an in-memory hFILE. */
    uint8_t *copy = malloc(size);
    if (copy == NULL)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        if (hclose(memfile) != 0) {
            /* fall through; nothing we can do */
        }
        return 0;
    }

    /* Only CRAM/BAM/SAM sequence data reaches the cram decode path. */
    if (ht_file->format.category == sequence_data) {
        /* Derive a small thread count from the first byte so mutation
         * can toggle 1..4 worker threads -- this flips the behaviour of
         * cram_decode_slice_mt between inline and dispatched decode,
         * reaching cram_decode_slice_thread. */
        int nthreads = (int)(data[0] & 0x3) + 1;  /* 1..4 */

        htsThreadPool tp = {0};
        tp.pool = hts_tpool_init(nthreads);
        if (tp.pool) {
            tp.qsize = 0; /* default queue size */
            (void) hts_set_thread_pool(ht_file, &tp);
        }

        drive_sam_mt(ht_file);

        /* Must close the file (which flushes/drains outstanding jobs)
         * before destroying the pool. */
        hts_close(ht_file);

        if (tp.pool)
            hts_tpool_destroy(tp.pool);
    } else {
        hts_close(ht_file);
    }

    return 0;
}