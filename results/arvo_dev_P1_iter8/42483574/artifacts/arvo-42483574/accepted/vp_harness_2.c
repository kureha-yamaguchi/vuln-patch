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
#include "htslib/vcf.h"
#include "htslib/thread_pool.h"

/*
 * H3 route: drive the same CRAM bytes as the reference harness, but witha
 * real thread pool attached to the htsFile so that cram_decode_slice_mt
 * dispatches cram_decode_slice_thread (fd->pool != NULL) instead of calling
 * cram_decode_slice inline.  This reaches the MD5-over-reference-span overflow
 * via cram_decode_slice_thread -> cram_decode_slice -> hts_md5_update, a route
 * no accepted harness exercises.
 *
 * NEW project functions called that are not in the accepted set:
 *   hts_tpool_init, hts_set_opt(HTS_OPT_THREAD_POOL), hts_tpool_destroy.
 *
 * We deliberately do NOT clamp any CRAM slice header fields: the fuzz bytes
 * (seeded with the recorded PoC) flow unmodified into the library so the
 * ref_seq_start / ref_seq_span / ref_base_id values that control the
 * overflowed span stay fully fuzzer-controlled.
 */

static hts_tpool *g_pool = NULL;

static void init_once(void) {
    static int done = 0;
    if (done) return;
    done = 1;
    /* A 2-thread pool so cram decode is actually dispatched to workers. */
    g_pool = hts_tpool_init(2);
}

static void hts_close_or_ignore(htsFile *file) {
    /* Never abort on close in the harness itself. */
    (void) hts_close(file);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    if (size == 0)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: in-memory hFILE. */
    uint8_t *copy = (uint8_t *)malloc(size);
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
        (void) hclose(memfile);
        return 0;
    }

    /* Only interested in CRAM/BAM/SAM sequence data for this route. */
    if (ht_file->format.category != sequence_data) {
        hts_close_or_ignore(ht_file);
        return 0;
    }

    /*
     * Attach the shared thread pool BEFORE reading records.  This sets
     * fd->pool for the CRAM reader so cram_decode_slice_mt takes the
     * multi-threaded dispatch branch (cram_decode_slice_thread), which is
     * the H3 route into the overflowing MD5 path.
     */
    if (g_pool) {
        htsThreadPool tp;
        tp.pool = g_pool;
        tp.qsize = 0;
        (void) hts_set_opt(ht_file, HTS_OPT_THREAD_POOL, &tp);
    }

    sam_hdr_t *hdr = sam_hdr_read(ht_file);
    if (hdr == NULL) {
        hts_close_or_ignore(ht_file);
        return 0;
    }

    /* Force header parsing, like the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close_or_ignore(ht_file);
        return 0;
    }

    /*
     * Drive the record-decode loop.  For CRAM this flows through
     * cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
     * cram_decode_slice_mt, which (with the pool set) dispatches
     * cram_decode_slice_thread and ultimately hts_md5_update over the
     * untrusted reference span.
     */
    int n = 0;
    while (sam_read1(ht_file, hdr, b) >= 0) {
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close_or_ignore(ht_file);
    return 0;
}