#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/thread_pool.h"

/* Open a CRAM/SAM/BAM htsFile over an in-memory copy of (data,size).
 * Mirrors the reference harness byte-to-API mapping exactly so the
 * recorded PoC remains a valid seed. */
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
    htsFile *hf = hts_hopen(memfile, "data", "rb");
    if (!hf) {
        hclose(memfile);   /* hts_hopen failure: we still own memfile */
        return NULL;
    }
    return hf;
}

/* Fully consume a sequence file, counting successfully decoded records.
 * Returns count via *out_recs; returns 0 on clean completion, -1 if a
 * hard read error (ret < -1) was seen. Uses a thread pool if pool!=NULL. */
static int consume_seq(htsFile *in, htsThreadPool *pool,
                       long *out_recs, int *out_err) {
    *out_recs = 0;
    *out_err = 0;

    if (pool)
        hts_set_opt(in, HTS_OPT_THREAD_POOL, pool);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr)
        return -1;

    /* Force header parsing, matching the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        return -1;
    }

    long recs = 0;
    int ret;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        recs++;
        if (recs > (1L << 24))  /* runaway guard */
            break;
    }
    if (ret < -1)
        *out_err = 1;

    *out_recs = recs;

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- Pass 1: multi-threaded route (cram_decode_slice_mt /
     * cram_decode_slice_thread). This drives the SAME crash region
     * through an entry path the existing single-threaded harness does
     * not exercise, producing a different stack to hts_md5_update. ---- */
    long recs_mt = -1;
    int err_mt = 0, opened_mt = 0;
    {
        htsFile *in = open_mem(data, size);
        if (in) {
            opened_mt = 1;
            if (in->format.category == sequence_data) {
                htsThreadPool p = {NULL, 0};
                p.pool = hts_tpool_init(2);
                if (p.pool) {
                    (void) consume_seq(in, &p, &recs_mt, &err_mt);
                    hts_tpool_destroy(p.pool);
                } else {
                    (void) consume_seq(in, NULL, &recs_mt, &err_mt);
                }
            } else {
                opened_mt = 0; /* not a sequence file; nothing to compare */
            }
            hts_close(in);
        }
    }

    /* ---- Pass 2: single-threaded route over the identical bytes. ---- */
    long recs_st = -1;
    int err_st = 0, opened_st = 0;
    {
        htsFile *in = open_mem(data, size);
        if (in) {
            if (in->format.category == sequence_data) {
                opened_st = 1;
                (void) consume_seq(in, NULL, &recs_st, &err_st);
            }
            hts_close(in);
        }
    }

    /* ---- Oracle: for a well-formed sequence file that both routes read
     * without a hard error, the number of records decoded must not depend
     * on whether a thread pool was attached. The MT and ST decoders share
     * all slice/record parsing logic; a divergence in record count while
     * neither route reported a read error indicates the two paths disagree
     * on the slice/container record accounting -- the very bookkeeping that
     * sizes the buffer the faulting hts_md5_update over-reads. No sanitizer
     * checks this. ---- */
    if (opened_mt && opened_st && !err_mt && !err_st &&
        recs_mt >= 0 && recs_st >= 0 && recs_mt != recs_st) {
        fprintf(stderr,
                "[oracle:cram_mt_record_count] MT decoded %ld records but "
                "ST decoded %ld for identical input (no read error reported)\n",
                recs_mt, recs_st);
        abort();
    }

    return 0;
}