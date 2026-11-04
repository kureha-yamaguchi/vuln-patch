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
 * H3: cram_decode_slice_thread via the multi-threaded decode path.
 *
 * Root cause: cram_decode_slice hashes a reference region sized by the
 * slice-header ref_seq_start/ref_seq_span without validating that span
 * against the actual block that supplies the reference bytes. The MT
 * dispatch path (fd->pool != NULL) runs the *same* cram_decode_slice body
 * in a worker thread via cram_decode_slice_thread, so a fix applied only
 * to the single-thread call site leaves this route reachable.
 *
 * Route divergence from the reference harness:
 *   - we enable a shared thread pool via hts_tpool_init + HTS_OPT_THREAD_POOL
 *     (or fall back to HTS_OPT_NTHREADS) BEFORE sam_read1, so cram decode is
 *     dispatched through cram_decode_slice_mt -> cram_decode_slice_thread.
 *   - this is a path no accepted harness drives: an explicitly thread-pooled
 *     CRAM read loop. The anchored crash (if it reproduces at all on the
 *     vulnerable build) now surfaces from a worker thread frame.
 *
 * The fuzz bytes drive the whole CRAM container/slice scaffold exactly as
 * the reference harness does (raw bytes into an in-memory hFILE, no
 * re-encoding), so the recorded PoC stays a valid seed; the ref_seq_* fields
 * are whatever the mutated input carves.
 */

static int initialised = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!initialised) {
        hts_set_log_level(HTS_LOG_OFF);
        initialised = 1;
    }

    if (size == 0)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: feed the raw
     * fuzz bytes to an in-memory hFILE and open as hts. */
    uint8_t *copy = (uint8_t *)malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *fp = hts_hopen(memfile, "data", "rb");
    if (!fp) {
        hclose(memfile);
        return 0;
    }

    /* Only interested in sequence data (CRAM/BAM/SAM). */
    if (fp->format.category != sequence_data) {
        hts_close(fp);
        return 0;
    }

    /* Enable a real thread pool so CRAM slice decode is dispatched into
     * cram_decode_slice_thread (fd->pool != NULL). This is the H3 route. */
    htsThreadPool tpool = { NULL, 0 };
    tpool.pool = hts_tpool_init(2);
    if (tpool.pool) {
        if (hts_set_opt(fp, HTS_OPT_THREAD_POOL, &tpool) != 0) {
            /* Fall back to the plain nthreads option if thread-pool opt
             * is not honoured for this file type. */
            hts_set_opt(fp, HTS_OPT_NTHREADS, 2);
        }
    } else {
        hts_set_opt(fp, HTS_OPT_NTHREADS, 2);
    }

    sam_hdr_t *hdr = sam_hdr_read(fp);
    if (!hdr) {
        hts_close(fp);
        if (tpool.pool)
            hts_tpool_destroy(tpool.pool);
        return 0;
    }

    /* Force header parsing, matching the reference harness. */
    (void)sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b) {
        /* Drive the multi-threaded CRAM decode loop. Each sam_read1 feeds
         * cram_get_bam_seq -> cram_next_slice -> cram_decode_slice_mt, which
         * (pool != NULL) dispatches cram_decode_slice_thread. The slice
         * ref_seq_start/ref_seq_span fields are whatever the fuzz bytes
         * carved -- unclamped. */
        int ret;
        int guard = 0;
        while ((ret = sam_read1(fp, hdr, b)) >= 0) {
            /* Touch record fields to make the decode "real" work. */
            if (b->core.n_cigar)
                (void)bam_endpos(b);
            if (++guard > 100000)
                break;
        }
        bam_destroy1(b);
    }

    sam_hdr_destroy(hdr);
    hts_close(fp);
    if (tpool.pool)
        hts_tpool_destroy(tpool.pool);
    return 0;
}