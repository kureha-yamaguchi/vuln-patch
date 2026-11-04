/*  Sibling-bug harness for H2: cram_decode_slice_thread (multi-threaded route)

    Feeds the fuzz input to hts_hopen exactly as the reference harness does
    (no prefix consumed, no re-encoding) so the recorded CRAM PoC remains a
    valid seed, then diverges by attaching a thread pool to the htsFile.

    When a thread pool is set, cram_decode_slice_mt dispatches
    cram_decode_slice_thread onto a worker thread, which calls the same
    cram_decode_slice -> hts_md5_update reference-region read along a
    separately-reachable path.  A fix only applied to the single-threaded
    call route would miss this one.
*/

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

static void view_sam_mt(htsFile *in) {
    if (!in)
        return;

    samFile *out = sam_open("/dev/null", "w");
    if (!out)
        return;

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close(out);
        return;
    }

    /* Force header parse, matching the reference harness behaviour. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    if (sam_hdr_write(out, hdr) != 0) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        return;
    }

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        return;
    }

    /* Same decode loop, but now driven through the threaded CRAM path:
       sam_read1 -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
       cram_decode_slice_mt -> (pool set) hts_tpool_dispatch2 ->
       cram_decode_slice_thread -> cram_decode_slice -> hts_md5_update. */
    while (sam_read1(in, hdr, b) >= 0) {
        if (sam_write1(out, hdr, b) < 0)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Keep the reference harness's byte-to-API mapping VERBATIM: the whole
       (data,size) buffer is the file content, no prefix consumed. */
    uint8_t *copy = malloc(size ? size : 1);
    if (copy == NULL)
        return 0;
    if (size)
        memcpy(copy, data, size);

    /* hopen does not take ownership of `copy`, but hts_hopen does. */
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

    /* DIVERGENCE: attach a thread pool so CRAM decoding is dispatched to a
       worker thread, exercising cram_decode_slice_thread -> cram_decode_slice
       (H2), a path distinct from the single-threaded one the PoC took. */
    if (ht_file->format.category == sequence_data &&
        ht_file->format.format == cram) {
        /* Enable all fields including SAM_SEQ so the reference/md5
           verification path in cram_decode_slice is taken. */
        hts_set_opt(ht_file, CRAM_OPT_REQUIRED_FIELDS, INT_MAX);
        /* Two worker threads forces fd->pool != NULL in cram_decode_slice_mt. */
        hts_set_threads(ht_file, 2);
        view_sam_mt(ht_file);
    } else if (ht_file->format.category == sequence_data) {
        view_sam_mt(ht_file);
    }
    /* Non-sequence inputs are uninteresting for this region; just close. */

    hts_close(ht_file);
    return 0;
}