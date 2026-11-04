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

/*
 * H3: cram_decode_slice_thread.
 *
 * Root cause: cram_decode_slice trusts the slice/block length read from
 * the CRAM container to be large enough for the data it feeds to
 * hts_md5_update, so a crafted ref/seq span over-reads the heap block.
 *
 * The PoC was single-threaded (fd->pool == NULL), so cram_decode_slice_mt
 * called cram_decode_slice directly on the main thread.  This harness forces
 * a thread pool onto the htsFile with hts_set_threads()/hts_set_opt() BEFORE
 * the sam_read1 loop, so fd->pool != NULL and cram_decode_slice_mt dispatches
 * cram_decode_slice_thread to a pooled worker -- a distinct route into the
 * same length-trusting code & hts_md5_update over-read.
 *
 * We keep the reference harness's bytes->API mapping intact: the whole
 * (data,size) buffer is handed to hopen("mem:")/hts_hopen unmodified, so the
 * recorded CRAM PoC remains a valid seed.  We only diverge by enabling the
 * multi-threaded decode path and by letting the first fuzz byte steer the
 * number of worker threads (so the fuzzer explores the pool-size / queueing
 * behaviour too), never clamping it to a single "safe" value.
 */

static int initialised = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!initialised) {
        hts_set_log_level(HTS_LOG_OFF);
        initialised = 1;
    }

    if (size < 1)
        return 0;

    /* Carve the worker-thread count from the fuzz input.  Give libFuzzer the
     * full low range so it can vary pool size / dispatch behaviour, but keep
     * it >=1 so a pool is actually created (fd->pool != NULL). */
    int nthreads = (int)(data[0] & 0x07) + 1;   /* 1..8 */

    /* hopen does not take ownership of the copy; hts_hopen does. */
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

    /* Only interested in sequence data (SAM/BAM/CRAM); CRAM is where the
     * multi-threaded decode route lives. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    /* Force a thread pool onto the file so the CRAM reader dispatches slice
     * decoding through cram_decode_slice_thread rather than calling
     * cram_decode_slice directly on the main thread.  This must happen before
     * we start reading records. */
    hts_set_threads(in, nthreads);

    samFile *out = sam_open("/dev/null", "w");
    if (out == NULL) {
        hts_close(in);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close(out);
        hts_close(in);
        return 0;
    }

    /* Force header parsing. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        hts_close(in);
        return 0;
    }

    /* Keep pulling records.  Each sam_read1 on a CRAM file drives
     * cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
     * cram_decode_slice_mt, which -- because fd->pool != NULL -- dispatches
     * cram_decode_slice_thread, exercising the length-trusting
     * hts_md5_update path on the pooled-worker route. */
    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        (void) sam_write1(out, hdr, b);
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(out);
    hts_close(in);   /* flushes/joins the thread pool */
    return 0;
}