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
 * Route goal: reach cram_decode_slice via the THREAD-POOL job path
 * (cram_decode_slice_mt -> hts_tpool_dispatch2 -> cram_decode_slice_thread),
 * a route no accepted harness drives (they all run single-threaded).
 *
 * The PoC byte-to-API mapping is kept identical to the reference harness:
 * (data,size) -> hopen("mem:") -> hts_hopen("rb") -> sam_read1 loop.
 * The only divergence that matters is that we attach an hts thread pool to
 * the htsFile via hts_set_opt(HTS_OPT_THREAD_POOL) BEFORE reading, so the
 * CRAM decoder takes the fd->pool != NULL branch in cram_decode_slice_mt.
 *
 * The same RAW-block inflated-uncomp_size root cause is then exercised in a
 * worker thread rather than inline, which the single-threaded fix path may
 * not cover.
 */

static hts_tpool *g_pool = NULL;

static void init_once(void) {
    static int done = 0;
    if (done) return;
    done = 1;
    g_pool = hts_tpool_init(2);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();
    if (size == 0)
        return 0;

    /* Mirror the reference harness byte handling exactly: a private copy
     * handed to the in-memory hFILE. */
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

    /* Only interested in sequence data (SAM/BAM/CRAM); let other formats go. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    /* NEW ROUTE: attach a thread pool so CRAM slice decoding dispatches to
     * cram_decode_slice_thread instead of running inline.  This is the key
     * divergence from every accepted harness. */
    if (g_pool) {
        htsThreadPool tp;
        tp.pool = g_pool;
        tp.qsize = 0;
        /* hts_set_opt is a public API; failure is non-fatal, we just fall
         * back to the single-threaded decode path. */
        (void) hts_set_opt(in, HTS_OPT_THREAD_POOL, &tp);
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close(in);
        return 0;
    }

    /* Force header parsing (as the reference harness does). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    /* Drive the same decode the reference harness drives, but now through the
     * multi-threaded slice decode path.  This walks every slice/record in the
     * crafted container, exercising cram_decode_slice (and its embedded-ref /
     * external-block uncomp_size trust) inside a worker thread. */
    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    /* Do NOT destroy g_pool: it is reused across inputs and the htsFile
     * teardown does not own it. */
    return 0;
}