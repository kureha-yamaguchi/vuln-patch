#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/* H5: drive the same sam_read1 -> cram_decode_slice route, but through the
 * multi-threaded decode path (cram_decode_slice_mt -> cram_decode_slice_thread)
 * so that cram_decode_estimate_sizes / the span-vs-block assumptions are
 * exercised from a worker thread rather than the single-thread call site.
 *
 * Byte-to-API mapping for the PoC is kept IDENTICAL to the reference harness:
 * the raw (data,size) buffer is handed to hopen("mem:")/hts_hopen and then
 * decoded via sam_hdr_read + sam_read1, no prefix consumed, no re-encoding.
 */

static int initialised = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!initialised) {
        hts_set_log_level(HTS_LOG_OFF);
        initialised = 1;
    }

    if (size == 0)
        return 0;

    /* hopen does not take ownership of copy; hts_hopen does. */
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
        hclose(memfile);
        return 0;
    }

    if (ht_file->format.category != sequence_data) {
        hts_close(ht_file);
        return 0;
    }

    /* NEW ROUTE: enable the thread pool so cram_next_slice dispatches via
     * cram_decode_slice_mt -> hts_tpool_dispatch2 -> cram_decode_slice_thread.
     * This drives the identical span/estimate-sizes code from a worker thread,
     * a call site a fix applied only to the single-thread path would miss.
     * Threads are seeded directly from the fuzz input so the mutator can vary
     * them, but kept small to keep execution fast. */
    int nthreads = 1 + (data[0] & 0x1); /* 1 or 2 */
    (void) hts_set_threads(ht_file, nthreads);

    sam_hdr_t *hdr = sam_hdr_read(ht_file);
    if (hdr == NULL) {
        hts_close(ht_file);
        return 0;
    }

    /* Force header parsing, as the reference harness does. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close(ht_file);
        return 0;
    }

    /* Decode loop: each sam_read1 drives cram_get_bam_seq -> cram_get_seq ->
     * cram_next_slice -> (mt) cram_decode_slice, where cram_decode_estimate_sizes
     * and the ref_seq_span-vs-block assumption live. */
    long count = 0;
    int ret;
    while ((ret = sam_read1(ht_file, hdr, b)) >= 0) {
        /* Touch decoded fields so the record is actually materialised. */
        if (b->core.l_qseq < 0) {
            /* A correct decode never yields a negative query length;
             * the estimate-sizes path sizes buffers from the RL series,
             * and an underestimate can corrupt lengths. */
            fprintf(stderr, "[oracle:neg_qlen] decoded l_qseq=%d < 0\n",
                    b->core.l_qseq);
            abort();
        }
        if (++count > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(ht_file);
    return 0;
}