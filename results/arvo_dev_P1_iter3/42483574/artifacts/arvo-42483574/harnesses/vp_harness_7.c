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
 * H2 route: decode CRAM slices on worker threads via a caller-owned shared
 * thread pool (hts_tpool_init + hts_set_thread_pool) instead of the
 * fd-private pool created by hts_set_threads.  cram_decode_slice_mt then
 * dispatches cram_decode_slice_thread -> cram_decode_slice on a worker,
 * where the slice-header ref_seq_start/ref_seq_span vs block-size
 * assumption feeds hts_md5_update.
 *
 * The input bytes are passed through unchanged (same mem: hFILE mapping as
 * the reference harness).  Pool shape and decode options are derived from
 * the trailing byte only, without consuming or altering the stream.
 */

static void drain_sam(htsFile *in, int with_output) {
    samFile *out = NULL;
    if (with_output) {
        out = sam_open("/dev/null", "w");
        if (!out) abort();
    }
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        if (out) hts_close(out);
        return;
    }
    (void) sam_hdr_count_lines(hdr, "SQ");
    if (out && sam_hdr_write(out, hdr) != 0) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        return;
    }
    bam1_t *b = bam_init1();
    if (b) {
        while (sam_read1(in, hdr, b) >= 0) {
            if (out && sam_write1(out, hdr, b) < 0)
                break;
        }
        bam_destroy1(b);
    }
    sam_hdr_destroy(hdr);
    if (out) hts_close(out);
}

static void run_pass(const uint8_t *data, size_t size, int nthreads,
                     int qsize, int req_extra, int decode_md5) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy) abort();
    memcpy(copy, data, size);
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return;
    }
    htsFile *fp = hts_hopen(memfile, "data", "rb");
    if (!fp) {
        hclose(memfile);
        return;
    }

    hts_tpool *pool = NULL;
    if (fp->format.category == sequence_data) {
        pool = hts_tpool_init(nthreads);
        if (pool) {
            htsThreadPool tp;
            tp.pool = pool;
            tp.qsize = qsize;
            hts_set_thread_pool(fp, &tp);
        }
        if (fp->format.format == cram) {
            /* Always keep SAM_SEQ so ref is fetched/MD5-verified; add
             * other fields from fuzz-controlled bits. */
            int req = SAM_SEQ | (req_extra & 0x7ff);
            hts_set_opt(fp, CRAM_OPT_REQUIRED_FIELDS, req);
            hts_set_opt(fp, CRAM_OPT_DECODE_MD5, decode_md5);
        }
        drain_sam(fp, 1);
    }

    hts_close(fp);
    if (pool)
        hts_tpool_destroy(pool);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    uint8_t ctl = data[size - 1];
    int nthreads   = 1 + (ctl & 3);           /* 1..4 workers */
    int qsize      = (ctl >> 2) & 3;          /* 0 => library default */
    if (qsize) qsize = qsize * nthreads;
    int req_extra  = (int)ctl * 0x0b;         /* vary required-field mix */
    int decode_md5 = (ctl >> 7) & 1;

    /* Pass 1: shared external pool, fuzz-chosen shape. */
    run_pass(data, size, nthreads, qsize, req_extra, decode_md5);

    /* Pass 2: same bytes, single worker with tiny queue -> forces the
     * nonblocking dispatch / job_pending re-entry path in cram_next_slice. */
    run_pass(data, size, 1, 1, ~req_extra, !decode_md5);

    return 0;
}