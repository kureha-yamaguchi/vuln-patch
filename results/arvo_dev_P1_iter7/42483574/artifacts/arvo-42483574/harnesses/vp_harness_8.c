#include <config.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/thread_pool.h"

/*
 * H6: cram_decode_slice_mt — threaded decode route.
 *
 * Root cause under test: cram_read_block allocates comp_size bytes for a RAW
 * (method 0) block but retains a separately-read, file-supplied uncomp_size
 * without validating uncomp_size == comp_size. cram_decode_slice's
 * embedded-reference branch then md5-updates ref_seq_span bytes from a buffer
 * that only holds comp_size bytes, over-reading the heap.
 *
 * The PoC reached this through the single-threaded inline call
 * (cram_decode_slice_mt with fd->pool == NULL falls straight to
 * cram_decode_slice). Here we attach a real thread pool to the htsFile BEFORE
 * reading, so cram_decode_slice_mt dispatches a job and the identical overflow
 * occurs inside cram_decode_slice_thread on a worker thread instead — a route
 * the single-threaded fix path may not cover.
 *
 * We keep the reference harness's bytes->API mapping intact: the whole (data,
 * size) buffer is handed to hopen("mem:",...) / hts_hopen exactly as the
 * original fuzz target does, so the recorded CRAM PoC is a valid seed and the
 * fuzzer owns the block method / comp_size / uncomp_size / slice-header fields.
 */

static hts_tpool *g_pool = NULL;

static void init_pool(void) {
    if (!g_pool) {
        /* Small pool; a single worker is enough to force the threaded
         * cram_decode_slice_mt -> hts_tpool_dispatch2 ->
         * cram_decode_slice_thread path. */
        g_pool = hts_tpool_init(2);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    init_pool();

    uint8_t *copy = malloc(size);
    if (copy == NULL)
        return 0;
    memcpy(copy, data, size);

    /* hopen does not take ownership of `copy`; hts_hopen does take over the
     * hFILE on success. Same construction as the reference harness so the PoC
     * container bytes are passed through verbatim. */
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (in == NULL) {
        hclose(memfile);
        free(copy);
        return 0;
    }

    /* Only sequence formats go down the CRAM decode path we care about. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        free(copy);
        return 0;
    }

    /* Attach the shared thread pool via HTS_OPT_THREAD_POOL. This is the key
     * divergence: it makes fd->pool non-NULL inside the cram reader, so when
     * cram_next_slice calls cram_decode_slice_mt, the slice is decoded on a
     * worker thread (cram_decode_slice_thread) rather than inline. The RAW
     * block / embedded-reference over-read then happens off the main thread. */
    if (g_pool) {
        htsThreadPool tp;
        tp.pool = g_pool;
        tp.qsize = 0;
        /* hts_set_opt may fail for non-threadable formats; ignore result. */
        (void) hts_set_opt(in, HTS_OPT_THREAD_POOL, &tp);
    }

    samFile *out = sam_open("/dev/null", "w");
    if (out == NULL) {
        hts_close(in);
        free(copy);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        sam_close(out);
        hts_close(in);
        free(copy);
        return 0;
    }

    /* Force header parsing, matching the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        sam_close(out);
        hts_close(in);
        free(copy);
        return 0;
    }

    /* Drive the threaded CRAM decode: sam_read1 -> cram_get_bam_seq ->
     * cram_get_seq -> cram_next_slice -> cram_decode_slice_mt (fd->pool set)
     * -> cram_decode_slice_thread -> cram_decode_slice -> hts_md5_update. */
    int ret;
    long n = 0;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        /* Consume each record; bound the loop so a crafted container that
         * decodes huge numbers of records can't stall the fuzzer. */
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    sam_close(out);
    hts_close(in);  /* flushes/drains the thread pool jobs owned by this fd */
    free(copy);     /* safe: hopen did not take ownership of copy */

    return 0;
}