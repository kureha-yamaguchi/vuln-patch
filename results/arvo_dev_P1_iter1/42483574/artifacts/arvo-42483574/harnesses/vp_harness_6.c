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
#include "htslib/thread_pool.h"

/*
 * Sibling-bug harness for the CRAM embedded-reference / MD5 over-read root cause.
 *
 * Original crash: hts_md5_update reads past the end of a CRAM block that was
 * sized by cram_read_block() but whose claimed ref_seq_span exceeds the actual
 * buffer length. The over-read happens inside cram_decode_slice, invoked in the
 * reference harness via the *single-threaded* direct call
 * cram_decode_slice_mt -> cram_decode_slice (fd->pool == NULL).
 *
 * This harness instead enables a thread pool on the CRAM file, so the slice is
 * dispatched through cram_decode_slice_mt -> hts_tpool_dispatch2 ->
 * cram_decode_slice_thread -> cram_decode_slice. The innermost decode is the
 * same, but the route in (and therefore the stack to any fault) is different,
 * and it exercises the thread-pool bookkeeping functions
 * (hts_tpool_process_sz, cram_decode_slice_thread, cram_next_slice's
 * job_pending path) that the single-threaded walk never touches.
 *
 * It also decodes the SAME bytes twice (once MT, once a second MT pass on a
 * fresh handle) and applies a determinism oracle: a correct decoder must
 * return the same number of successfully-decoded records for identical input.
 * A divergence that is not itself a crash is reported via [oracle:...] + abort,
 * catching a fix that silently truncates/varies output instead of rejecting
 * the malformed reference span.
 */

static long decode_count_mt(const uint8_t *data, size_t size, int nthreads,
                            int *saw_error) {
    *saw_error = 0;

    uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
    if (!copy)
        return -1;
    if (size)
        memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return -1;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
        return -1;
    }

    /* Only interested in the sequence (CRAM/SAM/BAM) category here. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return -2;
    }

    /* Enable the thread pool so CRAM decoding goes through the MT path:
     * cram_decode_slice_mt -> hts_tpool_dispatch2 -> cram_decode_slice_thread.
     * This is the uncovered route into the exact same faulting decode. */
    if (nthreads > 0)
        (void)hts_set_opt(in, HTS_OPT_NTHREADS, nthreads);

    /* Request all fields so SAM_SEQ is set and the reference path (the MD5
     * over-read site) is actually exercised. */
    (void)hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS,
                      SAM_SEQ | SAM_QUAL | SAM_AUX | SAM_RNAME | SAM_FLAG);

    samFile *out = sam_open("/dev/null", "w");
    if (!out) {
        hts_close(in);
        return -1;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        sam_close(out);
        hts_close(in);
        return -1;
    }

    /* Force header parsing, as the reference harness does. */
    (void)sam_hdr_count_lines(hdr, "SQ");

    if (sam_hdr_write(out, hdr) != 0) {
        sam_hdr_destroy(hdr);
        sam_close(out);
        hts_close(in);
        return -1;
    }

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        sam_close(out);
        hts_close(in);
        return -1;
    }

    long n = 0;
    int r;
    /* This loop drives sam_read1 -> cram_get_bam_seq -> cram_get_seq ->
     * cram_next_slice -> cram_decode_slice_mt (now with a pool) -> ... ->
     * cram_decode_slice -> hts_md5_update. */
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        if (sam_write1(out, hdr, b) < 0)
            break;
        n++;
        if (n > 1000000) /* don't spin forever on degenerate inputs */
            break;
    }
    if (r < -1)
        *saw_error = 1;

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    sam_close(out);
    hts_close(in);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Pass (data, size) to the API exactly as the reference harness does:
     * raw bytes into an in-memory hFILE, no length prefix, no re-encoding.
     * This keeps the recorded CRAM PoC a valid seed. */

    int err_mt = 0;
    long n_mt = decode_count_mt(data, size, 2, &err_mt);

    /* Second, independent pass with a different thread count on the SAME bytes.
     * A correct decoder is deterministic with respect to record count and
     * error outcome regardless of the number of worker threads. */
    int err_mt2 = 0;
    long n_mt2 = decode_count_mt(data, size, 4, &err_mt2);

    /* Determinism / thread-independence oracle.
     * Only compare when both passes actually ran the sequence path and did not
     * hit an error that aborted the stream (so we never flag inputs the library
     * legitimately rejected at different points). */
    if (n_mt >= 0 && n_mt2 >= 0 && !err_mt && !err_mt2) {
        if (n_mt != n_mt2) {
            fprintf(stderr,
                    "[oracle:cram_mt_record_count] thread-count affected "
                    "decoded record count: nthreads=2 -> %ld, nthreads=4 -> %ld\n",
                    n_mt, n_mt2);
            abort();
        }
    }

    return 0;
}