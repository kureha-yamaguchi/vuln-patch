#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H5-adjacent route, re-aimed for a NEW path into the crash region.
 *
 * The accepted set drives cram_decode_slice via the single-threaded inline
 * call (cram_get_bam_seq -> cram_next_slice -> cram_decode_slice_mt with
 * fd->pool == NULL -> cram_decode_slice).  This harness forces fd->pool != NULL
 * by attaching a thread pool to the htsFile via the public hts_set_opt() API,
 * so cram_decode_slice_mt dispatches a worker job and the decode runs inside
 * cram_decode_slice_thread (a region function no accepted harness reaches).
 *
 * The same RAW-block uncomp_size > comp_size over-read in cram_decode_slice
 * (embedded-reference md5 path) then fires in a worker thread rather than the
 * main thread - a route the single-threaded fix path may not cover.
 *
 * Bytes-to-API mapping is identical to the reference harness: (data,size) is
 * handed to the in-memory CRAM parser verbatim.  Ownership rules are obeyed:
 * hopen does NOT take ownership of the copy, hts_hopen DOES take ownership of
 * the hFILE, so we never double-free or free something the library owns.
 */

static hts_tpool *g_pool = NULL;

static void ensure_pool(void) {
    if (!g_pool)
        g_pool = hts_tpool_init(2);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    ensure_pool();

    /* hopen does NOT take ownership of `copy`; we must free it ourselves. */
    uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    /* hts_hopen takes ownership of memfile on success. */
    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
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
     * NEW ROUTE: attach a thread pool so the CRAM reader uses the
     * multi-threaded slice decode path (cram_decode_slice_mt dispatching
     * cram_decode_slice_thread) instead of the inline single-threaded call.
     */
    if (g_pool) {
        htsThreadPool tp;
        tp.pool = g_pool;
        tp.qsize = 0;
        /* Public option; drives fd->pool != NULL inside the CRAM decoder. */
        (void) hts_set_opt(in, HTS_OPT_THREAD_POOL, &tp);
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        free(copy);
        return 0;
    }

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        free(copy);
        return 0;
    }

    /*
     * Drive the records.  With the thread pool attached, each slice is decoded
     * through cram_decode_slice_thread in a worker thread, so the embedded
     * reference / RAW uncomp_size over-read in cram_decode_slice (and the
     * subsequent hts_md5_update) occurs on the worker path.
     */
    int ret;
    int count = 0;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        if (++count > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);   /* flushes/joins pool jobs for this file; frees owned buffer */
    free(copy);      /* copy belongs to us (hopen did not take it) */

    /* g_pool is intentionally kept alive across inputs (static, reused). */
    return 0;
}