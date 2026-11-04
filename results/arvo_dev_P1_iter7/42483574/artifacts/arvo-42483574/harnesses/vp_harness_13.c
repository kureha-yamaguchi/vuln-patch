#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H1 harness: drive the BYTE_ARRAY_STOP-over-RAW-external-block root cause.
 *
 * Root cause: cram_read_block trusts a file-supplied uncomp_size for RAW
 * (method 0) blocks without checking it equals comp_size. Consumers such as
 * cram_byte_array_stop_decode_block then set cp_end = b->data + b->uncomp_size
 * and scan/copy past the real comp_size allocation when a data series (e.g.
 * read names, RN) is BYTE_ARRAY_STOP over such a block.
 *
 * Anchor: keep the reference harness bytes->API mapping (raw (data,size) into
 * an in-memory hFILE, opened as an htsFile, read with sam_read1). The seeded
 * PoC therefore remains a valid seed.
 *
 * New route: we open the SAME bytes twice -- once single-threaded and once
 * multi-threaded (thread pool attached, so cram_decode_slice is reached via
 * cram_decode_slice_mt -> thread pool -> cram_decode_slice_thread, a path no
 * accepted harness drives) -- and we drive sam_read1 to completion on both.
 *
 * Metamorphic oracle: for any correct implementation, the number of records
 * successfully read from the same byte stream must not depend on whether a
 * thread pool is attached. A disagreement that is not just a hard read error
 * indicates a path-dependent decode (exactly the kind of gap a single-threaded
 * fix would leave in the mt path).
 */

static hts_tpool *g_pool = NULL;

static int run_once(const uint8_t *data, size_t size, int use_threads,
                    int *hard_error) {
    *hard_error = 0;

    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return -1;
    if (size)
        memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return -1;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
        return -1;
    }

    /* Only interested in CRAM/BAM/SAM sequence data. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return -1;
    }

    /* Attach a thread pool for the mt route. */
    if (use_threads && g_pool) {
        htsThreadPool tp;
        tp.pool = g_pool;
        tp.qsize = 0;
        /* If this fails, we simply stay single-threaded; still a valid run. */
        hts_set_opt(in, HTS_OPT_THREAD_POOL, &tp);
    }

    /* Force the CRAM decoder to materialise sequence and auxiliary data so the
     * data-series codecs (including BYTE_ARRAY_STOP read names) actually run. */
    hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS,
                SAM_SEQ | SAM_QUAL | SAM_QNAME | SAM_AUX | SAM_RGAUX);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return -1;
    }

    /* Force header parsing, mirroring the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return -1;
    }

    int nrec = 0;
    int r;
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        nrec++;
        if (nrec > 1000000) /* keep per-input work bounded */
            break;
    }
    if (r < -1)
        *hard_error = 1;

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return nrec;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Initialise the shared thread pool once. */
    if (!g_pool) {
        g_pool = hts_tpool_init(2);
    }

    int err_st = 0, err_mt = 0;

    /* Single-threaded route (the classic inline cram_decode_slice path). */
    int n_st = run_once(data, size, 0, &err_st);

    /* Multi-threaded route (cram_decode_slice_mt -> thread pool worker). */
    int n_mt = run_once(data, size, 1, &err_mt);

    /* Metamorphic oracle: same bytes, same required fields, differing only in
     * whether a thread pool is attached, must yield the same number of
     * successfully decoded records. We only assert when BOTH runs reached a
     * clean end-of-stream (no hard read error), so library-rejected inputs do
     * not produce false positives. */
    if (!err_st && !err_mt && n_st >= 0 && n_mt >= 0 && n_st != n_mt) {
        fprintf(stderr,
                "[oracle:cram_mt_record_count] single-threaded decoded %d "
                "records but multi-threaded decoded %d from identical bytes\n",
                n_st, n_mt);
        abort();
    }

    return 0;
}