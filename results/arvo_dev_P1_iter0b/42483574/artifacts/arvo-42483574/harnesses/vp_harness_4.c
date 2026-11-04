#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * Root cause under analysis:
 *   cram_decode_slice() (cram/cram_decode.c:~2292) calls hts_md5_update()
 *   over a reference region sized from ref_seq_start/ref_seq_span, but the
 *   underlying block was allocated by cram_read_block() with a smaller
 *   uncomp_size.  The bounds check "s->ref_end - s->ref_start > b->uncomp_size"
 *   is the assumption the PoC violates, leading to a heap-buffer-overflow READ.
 *
 * The already-explored path drove this through the single-threaded
 * sam_read1 -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
 * cram_decode_slice chain.
 *
 * This harness routes the SAME CRAM byte-shape through a DIFFERENT entry:
 *   - multi-threaded decode (hts_set_threads), which forces
 *     cram_next_slice -> cram_decode_slice_mt -> hts_tpool_dispatch2 ->
 *     cram_decode_slice_thread -> cram_decode_slice.
 *     This reaches the same faulting frame along a distinct stack and
 *     exercises the thread-pool route-in functions the single-threaded
 *     path never touches.
 *
 * It also adds a metamorphic oracle [oracle:mt_st_reccount]: the number of
 * records successfully read must not depend on the thread count, for any
 * correct implementation.  A divergence that is not caused by an outright
 * decode error reveals a correctness bug the sanitizer alone would miss.
 */

static void hts_close_quiet(htsFile *f) {
    if (f) hts_close(f);
}

/* Decode the given bytes with `nthreads` worker threads, return the number of
 * records read (>=0), or -1 if the file could not be opened as sequence data. */
static long decode_count(const uint8_t *data, size_t size, int nthreads) {
    uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
    if (!copy) return -1;
    if (size) memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return -1;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        /* hts_hopen took no ownership on failure path; close memfile. */
        hclose(memfile);
        return -1;
    }

    if (in->format.category != sequence_data) {
        hts_close_quiet(in);
        return -1;
    }

    /* Enable the multi-threaded decode route for nthreads > 0.
     * This is what flips cram_next_slice into the cram_decode_slice_mt
     * dispatch path. */
    if (nthreads > 0) {
        /* Ignore failure: if threads can't be set we still get valid
         * (single-threaded) behaviour. */
        (void)hts_set_threads(in, nthreads);
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close_quiet(in);
        return -1;
    }

    /* Force header parsing, matching the reference harness's intent. */
    (void)sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close_quiet(in);
        return -1;
    }

    long nrec = 0;
    int ret;
    /* Cap the loop so a pathological record stream can't spin forever,
     * while still allowing deep decode into cram_decode_slice. */
    while (nrec < 1000000 && (ret = sam_read1(in, hdr, b)) >= 0) {
        nrec++;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close_quiet(in);
    return nrec;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* Primary exploration: run the SAME input through the multi-threaded
     * CRAM decode path.  The PoC seed flows straight in here (no re-encoding,
     * no length prefix) exactly as the reference harness passes it, but the
     * thread pool changes the stack that reaches cram_decode_slice /
     * hts_md5_update. */
    long mt = decode_count(data, size, 2);

    /* Secondary: single-threaded decode of the identical bytes for the
     * metamorphic comparison. */
    long st = decode_count(data, size, 0);

    /* [oracle:mt_st_reccount]
     * If both decoders opened the file as sequence data and ran to a clean
     * end (neither returned the "couldn't open" sentinel), a correct
     * implementation must yield the same number of records regardless of
     * thread count.  The record count does not depend on parallelism.
     *
     * We only fire when both sides produced a non-negative count, i.e. both
     * actually decoded, so a file rejected in one configuration (e.g. due to
     * resource setup) does not produce a false positive. */
    if (mt >= 0 && st >= 0 && mt != st) {
        fprintf(stderr,
                "[oracle:mt_st_reccount] record count differs by thread count: "
                "mt(threads=2)=%ld st(threads=0)=%ld\n",
                mt, st);
        abort();
    }

    return 0;
}