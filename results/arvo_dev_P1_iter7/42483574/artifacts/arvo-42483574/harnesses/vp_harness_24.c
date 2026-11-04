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
 * H5-adjacent route: drive the CRAM RAW-block uncomp_size defect through the
 * MULTI-THREADED decode path (cram_decode_slice_mt -> cram_decode_slice_thread),
 * a worker-thread route into the same region that the single-threaded anchor
 * harness does not take.
 *
 * We keep the reference harness's exact bytes->API mapping: the fuzz bytes are
 * handed to the library verbatim via an in-memory hFILE, so the recorded CRAM
 * PoC remains a valid seed. We then attach a thread pool (a public option path
 * no accepted harness uses for the read side here) so that fd->pool != NULL and
 * cram_decode_slice is reached through the thread-pool job dispatch rather than
 * inline.
 */

static hts_tpool *g_pool = NULL;

static void ensure_init(void) {
    static int done = 0;
    if (done) return;
    done = 1;
    g_pool = hts_tpool_init(2);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();

    if (size == 0)
        return 0;

    /* hopen does not take ownership of this copy. */
    uint8_t *copy = (uint8_t *)malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        if (hclose(memfile) != 0) {
            /* hopen failed to be consumed; free our copy to avoid leak. */
        }
        free(copy);
        return 0;
    }

    /* Only interested in sequence data (SAM/BAM/CRAM). */
    if (in->format.category != sequence_data) {
        hts_close(in);
        free(copy);
        return 0;
    }

    /*
     * Attach the thread pool so the CRAM reader uses cram_decode_slice_mt's
     * worker-thread dispatch path (fd->pool != NULL). This is the NEW route:
     * the same RAW-block uncomp_size over-read is reached inside a worker
     * thread via cram_decode_slice_thread rather than the inline call.
     */
    if (g_pool) {
        htsThreadPool tp;
        tp.pool = g_pool;
        tp.qsize = 0;
        /* HTS_OPT_THREAD_POOL applies the pool to this file. */
        (void)hts_set_opt(in, HTS_OPT_THREAD_POOL, &tp);
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        free(copy);
        return 0;
    }

    /* Force header parsing, mirroring the reference harness. */
    (void)sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        free(copy);
        return 0;
    }

    /*
     * Drive the decode loop. On the vulnerable build the RAW-block uncomp_size
     * defect fires inside the thread-pool decode path (a distinct route from
     * the single-threaded anchor). Cap iterations so each input stays fast.
     */
    int iters = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        if (++iters > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    free(copy);
    return 0;
}