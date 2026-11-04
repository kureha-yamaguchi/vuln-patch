#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/thread_pool.h"

/*
 * H3: drive cram_decode_slice via the MULTI-THREADED route
 * (cram_decode_slice_mt -> thread pool -> cram_decode_slice_thread ->
 *  cram_decode_slice), a path no accepted harness exercises.
 *
 * The accepted harnesses open the htsFile single-threaded and loop on
 * sam_read1, so decode goes through the inline cram_decode_slice call.
 * Here we attach a thread pool to the htsFile BEFORE reading, so the
 * same embedded-reference / RAW-block-with-inflated-uncomp_size overflow
 * is reached from a worker thread instead.  The embedded-ref branch in
 * cram_decode_slice only guards ref_seq_span against b->uncomp_size (the
 * untrusted inflated value), not the real comp_size allocation.
 *
 * We keep the PoC bytes-to-API mapping exactly: the whole (data,size)
 * buffer is handed to hopen("mem:",...) just like the reference harness,
 * so the recorded PoC remains a valid seed.  The only new behaviour is
 * the threading option carved from a leading control byte.
 */

static htsThreadPool g_pool = {NULL, 0};
static int g_pool_ready = 0;

static void ensure_pool(int nthreads) {
    if (g_pool_ready)
        return;
    if (nthreads < 1) nthreads = 1;
    if (nthreads > 4) nthreads = 4;
    g_pool.pool = hts_tpool_init(nthreads);
    g_pool.qsize = 0;
    g_pool_ready = 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* We still pass the full (data,size) to the input API, unchanged, to
     * preserve the PoC mapping.  We only peek at the first byte to decide
     * threading, but we do NOT strip it from the stream -- the library's
     * CRAM magic parser tolerates its presence being part of the normal
     * byte stream only when it matches, so to keep the seed valid we feed
     * the untouched buffer and derive the thread count from size. */
    if (size < 4)
        return 0;

    /* Derive a thread count from the input so the fuzzer can toggle the
     * route, but never clamp the CRAM payload itself. */
    int nthreads = 1 + (int)(size & 3u);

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
        hclose(memfile); /* consumes memfile */
        return 0;
    }

    /* NEW ROUTE: attach a thread pool so CRAM decoding dispatches slices
     * through cram_decode_slice_mt -> cram_decode_slice_thread, reaching
     * cram_decode_slice (and hts_md5_update) off the main thread. */
    if (ht_file->format.category == sequence_data &&
        ht_file->format.format == cram) {
        ensure_pool(nthreads);
        if (g_pool_ready && g_pool.pool) {
            /* May fail for non-threadable backends; ignore errors. */
            (void) hts_set_opt(ht_file, HTS_OPT_THREAD_POOL, &g_pool);
        }
    }

    if (ht_file->format.category != sequence_data) {
        hts_close(ht_file);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(ht_file);
    if (hdr == NULL) {
        hts_close(ht_file);
        return 0;
    }

    /* Force header parse (same as reference harness). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close(ht_file);
        return 0;
    }

    /*
     * Drive the full record stream through the THREADED decode path.
     * Each sam_read1 pulls records out of slices decoded by worker
     * threads, which is where cram_decode_slice runs for this harness.
     *
     * Oracle: any record the library returns as "mapped" (tid >= 0) with
     * a non-zero query length must have a sequence length that matches
     * the CIGAR-implied reference span relationship loosely -- a decoded
     * record whose l_qseq is negative or absurdly large relative to the
     * record's data block indicates the decoder trusted an inflated
     * length (the same root cause: untrusted size used as real length).
     */
    int r;
    while ((r = sam_read1(ht_file, hdr, b)) >= 0) {
        int32_t qlen = b->core.l_qseq;

        /* A correct decoder never yields a negative query length. */
        if (qlen < 0) {
            fprintf(stderr,
                "[oracle:neg_l_qseq] decoded record has l_qseq=%d\n",
                (int)qlen);
            abort();
        }

        /* The sequence+quality arrays live inside b->data; their implied
         * size must not exceed the record's allocated data length.  If it
         * does, a size field was trusted beyond the real allocation --
         * the same assumption that drives the embedded-ref overflow. */
        if (qlen > 0) {
            /* bytes used by seq ((qlen+1)/2) + qual (qlen) must fit in
             * the record data region after name+cigar. */
            uint32_t seq_bytes = (uint32_t)((qlen + 1) >> 1);
            uint64_t need = (uint64_t)b->core.l_qname +
                            (uint64_t)b->core.n_cigar * 4u +
                            (uint64_t)seq_bytes +
                            (uint64_t)qlen;
            if (b->l_data >= 0 && need > (uint64_t)b->l_data) {
                fprintf(stderr,
                    "[oracle:len_overrun] implied record bytes %llu > "
                    "l_data %d (l_qseq=%d n_cigar=%u l_qname=%u)\n",
                    (unsigned long long)need, (int)b->l_data,
                    (int)qlen, (unsigned)b->core.n_cigar,
                    (unsigned)b->core.l_qname);
                abort();
            }
        }
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(ht_file);
    return 0;
}