#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * Route: open the fuzzed bytes as an hts file (same bytes->API mapping as the
 * reference harness: hopen("mem:",...) + hts_hopen), then drive CRAM decoding
 * through sam_read1() with a MULTI-THREADED decode path enabled via the public
 * hts_set_opt(HTS_OPT_NTHREADS) option.  That forces cram_get_bam_seq ->
 * cram_next_slice -> cram_decode_slice_mt -> hts_tpool_dispatch2 ->
 * cram_decode_slice_thread -> cram_decode_slice, a different entry into the
 * same cram_decode_slice / hts_md5_update region than the single-threaded path
 * the earlier harnesses took.
 *
 * Oracle: after each successful read we re-serialise the record with sam_write1
 * to a null sink and sanity-check structural invariants of the decoded bam1_t
 * that any correct decoder must satisfy (l_qseq non-negative, data length
 * covers the fixed fields).  A violation that is not a memory error is reported
 * explicitly, catching a fix that suppresses the overflow symptom but leaves a
 * mis-sized record behind.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    uint8_t *copy = malloc(size);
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
        hclose(memfile);
        return 0;
    }

    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    /* New route: enable the multi-threaded CRAM decode dispatch path. */
    (void) hts_set_opt(in, HTS_OPT_NTHREADS, 2);

    samFile *out = sam_open("/dev/null", "w");
    if (!out) {
        hts_close(in);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        sam_close(out);
        hts_close(in);
        return 0;
    }

    (void) sam_hdr_write(out, hdr);

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        sam_close(out);
        hts_close(in);
        return 0;
    }

    int ret;
    long guard = 0;
    while ((ret = sam_read1(in, hdr, b)) >= 0 && guard++ < 100000) {
        /* Oracle: structural invariants of a decoded alignment record. */
        if (b->core.l_qseq < 0) {
            fprintf(stderr, "[oracle:l_qseq_negative] l_qseq=%d\n",
                    b->core.l_qseq);
            abort();
        }
        /* The variable-length data region must at least hold the read name,
         * which is always present and NUL-terminated. */
        if (b->core.l_qname > 0 && b->l_data < b->core.l_qname) {
            fprintf(stderr,
                    "[oracle:data_shorter_than_qname] l_data=%d l_qname=%u\n",
                    b->l_data, (unsigned)b->core.l_qname);
            abort();
        }

        if (sam_write1(out, hdr, b) < 0)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    sam_close(out);
    hts_close(in);
    return 0;
}