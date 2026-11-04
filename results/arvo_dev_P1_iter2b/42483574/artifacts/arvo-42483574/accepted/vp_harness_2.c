#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"
#include "htslib/thread_pool.h"

/*
 * Sibling-route harness for the cram_decode_slice / hts_md5_update
 * heap-buffer-overflow.  Accepted harnesses reach the crash via the
 * single-threaded path (cram_decode_slice_mt -> cram_decode_slice directly,
 * because fd->pool is NULL).  Here we attach a real thread pool via
 * hts_set_opt(HTS_OPT_NTHREADS)/htsThreadPool, so cram_decode_slice_mt takes
 * the hts_tpool_dispatch2 branch into cram_decode_slice_thread and the
 * results are drained through hts_tpool_next_result_wait /
 * hts_tpool_result_data inside cram_next_slice.  That drives the same slice
 * decode (and the same hts_md5_update call site) along a different call graph
 * no accepted harness exercises.
 *
 * The (data,size) -> API mapping is identical to the reference harness
 * (hopen("mem:") + hts_hopen), so the recorded PoC is a valid seed.
 */

static void view_sam_mt(htsFile *in) {
    if (!in)
        return;

    samFile *out = sam_open("/dev/null", "w");
    if (!out)
        return;

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close(out);
        return;
    }

    /* Force header parsing, same as reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    if (sam_hdr_write(out, hdr) != 0) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        return;
    }

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        return;
    }

    /* Drive the multi-threaded CRAM decode path: sam_read1 -> cram_get_bam_seq
     * -> cram_get_seq -> cram_next_slice -> cram_decode_slice_mt (pool != NULL)
     * -> dispatch to cram_decode_slice_thread -> cram_decode_slice ->
     * hts_md5_update. */
    while (sam_read1(in, hdr, b) >= 0) {
        if (sam_write1(out, hdr, b) < 0)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    hFILE *memfile;
    uint8_t *copy = malloc(size);
    if (copy == NULL)
        return 0;
    memcpy(copy, data, size);

    memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        hclose(memfile);
        return 0;
    }

    /* Attach a real thread pool so the CRAM reader uses the dispatch path.
     * Build a small pool; this is the key divergence from existing harnesses. */
    htsThreadPool tpool = { NULL, 0 };
    tpool.pool = hts_tpool_init(2);
    if (tpool.pool) {
        /* If this fails we simply fall back to single-threaded behaviour. */
        (void) hts_set_opt(ht_file, HTS_OPT_THREAD_POOL, &tpool);
    }

    switch (ht_file->format.category) {
        case sequence_data:
            view_sam_mt(ht_file);
            break;
        default:
            break;
    }

    hts_close(ht_file);

    if (tpool.pool)
        hts_tpool_destroy(tpool.pool);

    return 0;
}