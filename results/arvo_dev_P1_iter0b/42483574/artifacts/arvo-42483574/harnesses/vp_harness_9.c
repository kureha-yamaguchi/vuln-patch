/* hts_open_fuzzer.c -- sibling-bug harness for the CRAM cram_decode_slice /
 * hts_md5_update heap-buffer-overflow.
 *
 * Root cause under test: cram_decode_slice drives hts_md5_update over a span
 * derived from record/slice header fields that is not validated against the
 * size of the block actually allocated by cram_read_block.  The original
 * crash is an over-read inside hts_md5_update.
 *
 * Instead of re-walking the single-threaded view_sam path (already covered),
 * we route the SAME input bytes through the MULTI-THREADED decode path
 * (cram_decode_slice_mt -> hts_tpool_dispatch2 -> cram_decode_slice_thread),
 * which has a different innermost stack to the fault, and we add a
 * metamorphic oracle: single-threaded and multi-threaded decode of the
 * byte-identical file must produce the same number of successfully-read
 * records (and the same per-record core fields), because thread count is not
 * part of the file's semantics.  Any disagreement is a real bug no sanitizer
 * reports.
 */
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/thread_pool.h"

/* Open the (data,size) bytes exactly as the reference harness does: no length
 * prefix, no re-encoding; hopen over a mem: buffer, then hts_hopen. */
static htsFile *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return NULL;
    if (size)
        memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return NULL;
    }

    htsFile *f = hts_hopen(memfile, "data", "rb");
    if (!f) {
        hclose(memfile); /* frees copy via mem backend ownership */
        return NULL;
    }
    return f;
}

/* Decode the whole file, accumulating a cheap fingerprint of the record
 * stream.  Returns number of records read; *fp receives the fingerprint. */
static long decode_all(const uint8_t *data, size_t size,
                       int nthreads, uint64_t *fp) {
    uint64_t acc = 1469598103934665603ULL; /* FNV-1a offset */
    long nrec = 0;

    htsFile *in = open_mem(data, size);
    if (!in)
        return -1;

    /* Only exercise sequence data; otherwise bail (same as reference). */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return -1;
    }

    htsThreadPool tp = {NULL, 0};
    if (nthreads > 0) {
        tp.pool = hts_tpool_init(nthreads);
        if (tp.pool)
            hts_set_opt(in, HTS_OPT_THREAD_POOL, &tp);
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        if (tp.pool)
            hts_tpool_destroy(tp.pool);
        return -1;
    }

    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        if (tp.pool)
            hts_tpool_destroy(tp.pool);
        return -1;
    }

    int r;
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        /* Fold stable, decoder-independent core fields into fingerprint. */
        uint64_t v = 0;
        v ^= (uint64_t)(uint32_t)b->core.tid;
        v = v * 1099511628211ULL;
        v ^= (uint64_t)(uint64_t)b->core.pos;
        v = v * 1099511628211ULL;
        v ^= (uint64_t)(uint32_t)b->core.flag;
        v = v * 1099511628211ULL;
        v ^= (uint64_t)(uint32_t)b->core.l_qseq;
        v = v * 1099511628211ULL;
        v ^= (uint64_t)(uint32_t)b->core.n_cigar;

        acc ^= v;
        acc *= 1099511628211ULL;
        nrec++;

        if (nrec > 1000000) /* runaway guard */
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    if (tp.pool)
        hts_tpool_destroy(tp.pool);

    if (fp)
        *fp = acc;
    return nrec;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Path A: single-threaded decode (cram_decode_slice directly). */
    uint64_t fp_st = 0;
    long n_st = decode_all(data, size, 0, &fp_st);

    /* Path B: multi-threaded decode of the byte-identical input, which drives
     * cram_decode_slice_mt -> cram_decode_slice_thread -- a DIFFERENT
     * innermost stack into the same cram_decode_slice / hts_md5_update code,
     * and the path not walked by the existing view_sam harness. */
    uint64_t fp_mt = 0;
    long n_mt = decode_all(data, size, 2, &fp_mt);

    /* Oracle: thread count must not change the decoded record stream.
     * Only assert when both decodes ran to completion (>=0); a decode that
     * was rejected before producing records (-1) is not a disagreement we
     * can attribute to the decoder. */
    if (n_st >= 0 && n_mt >= 0) {
        if (n_st != n_mt) {
            fprintf(stderr,
                    "[oracle:cram_mt_record_count] single-threaded decode "
                    "produced %ld records but multi-threaded produced %ld "
                    "for identical input\n", n_st, n_mt);
            abort();
        }
        if (n_st > 0 && fp_st != fp_mt) {
            fprintf(stderr,
                    "[oracle:cram_mt_record_content] single- and "
                    "multi-threaded decode of identical input produced the "
                    "same count (%ld) but differing record contents "
                    "(st=%016llx mt=%016llx)\n",
                    n_st,
                    (unsigned long long)fp_st,
                    (unsigned long long)fp_mt);
            abort();
        }
    }

    return 0;
}