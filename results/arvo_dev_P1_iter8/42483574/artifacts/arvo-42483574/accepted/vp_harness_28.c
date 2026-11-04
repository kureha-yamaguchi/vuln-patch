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

/*
 * H3: cram_decode_slice_thread.
 *
 * Route: open the CRAM stream from the fuzz bytes, then enable the thread
 * pool via hts_set_threads() BEFORE the sam_read1() loop, so that
 * cram_decode_slice_mt sees fd->pool != NULL and dispatches
 * cram_decode_slice_thread -> cram_decode_slice -> hts_md5_update in a
 * worker thread.
 *
 * The anchor's bytes-to-API mapping is preserved exactly: (data,size) is
 * copied into a mem: hFILE and handed to hts_hopen just like the reference
 * harness, so the recorded CRAM PoC remains a valid seed. The only
 * divergence is the multi-threaded decode path (a route no accepted
 * harness takes: hts_set_threads is not in the covered list), reached
 * before the crashing call.
 */

static int g_init_done = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_init_done) {
        hts_set_log_level(HTS_LOG_OFF);
        g_init_done = 1;
    }

    if (size == 0)
        return 0;

    uint8_t *copy = (uint8_t *)malloc(size);
    if (copy == NULL)
        return 0;
    memcpy(copy, data, size);

    /* hopen does not take ownership of `copy`, but hts_hopen does. */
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

    /* Only drive the sequence (SAM/BAM/CRAM) path deeper. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    /*
     * Enable threaded decoding BEFORE reading records.  hts_set_threads
     * creates and owns its own thread pool (the library builds it
     * internally), so there is no caller-side pool-pointer misuse here.
     * This makes cram_decode_slice_mt dispatch cram_decode_slice_thread,
     * taking the multi-threaded route into the span/MD5 overflow site.
     */
    (void) hts_set_threads(in, 2);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close(in);
        return 0;
    }

    /* Force header parse (matches reference harness behaviour). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    /*
     * Drive records through the threaded CRAM decode path.  This is where
     * cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
     * cram_decode_slice_mt dispatches worker threads that run
     * cram_decode_slice and the reference-span MD5 digest.
     */
    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        /* Touch the record cheaply so decode work is not elided. */
        if (b->core.l_qseq < 0) {
            /* impossible for a valid record */
            break;
        }
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}