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
 * Route: an externally owned thread pool is attached with hts_set_thread_pool()
 * (rather than hts_set_threads), so CRAM slices are decoded by
 * cram_decode_slice_thread() via cram_decode_slice_mt -> hts_tpool_dispatch2.
 * The slice MD5 check in cram_decode_slice (hts_md5_update over the
 * embedded/external reference region) then runs on a worker thread.
 *
 * Oracle: incremental MD5 (split at an input-derived point) must equal
 * one-shot MD5 over the same bytes.
 */

static void md5_oracle(const uint8_t *data, size_t size) {
    unsigned char d1[16], d2[16];
    hts_md5_context *a = hts_md5_init();
    hts_md5_context *b = hts_md5_init();
    if (!a || !b) {
        if (a) hts_md5_destroy(a);
        if (b) hts_md5_destroy(b);
        return;
    }
    hts_md5_update(a, data, size);
    hts_md5_final(d1, a);

    size_t split = size ? (data[0] * (size_t)131) % (size + 1) : 0;
    hts_md5_update(b, data, split);
    hts_md5_update(b, data + split, size - split);
    hts_md5_final(d2, b);

    if (memcmp(d1, d2, 16) != 0) {
        fprintf(stderr, "[oracle:md5-split] incremental md5 differs from one-shot\n");
        abort();
    }
    hts_md5_destroy(a);
    hts_md5_destroy(b);
}

static void view_sam_pooled(htsFile *in) {
    samFile *out = sam_open("/dev/null", "w");
    if (!out) abort();
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close(out);
        return;
    }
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
    while (sam_read1(in, hdr, b) >= 0) {
        if (sam_write1(out, hdr, b) < 0)
            break;
    }
    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(out);
}

static void view_vcf(htsFile *in) {
    vcfFile *out = vcf_open("/dev/null", "w");
    if (!out) abort();
    bcf_hdr_t *hdr = bcf_hdr_read(in);
    if (hdr == NULL) {
        hts_close(out);
        return;
    }
    if (bcf_hdr_write(out, hdr) != 0) {
        bcf_hdr_destroy(hdr);
        hts_close(out);
        return;
    }
    bcf1_t *rec = bcf_init();
    if (rec == NULL) {
        bcf_hdr_destroy(hdr);
        hts_close(out);
        return;
    }
    while (bcf_read(in, hdr, rec) >= 0) {
        if (bcf_write(out, hdr, rec) < 0)
            break;
    }
    bcf_destroy(rec);
    bcf_hdr_destroy(hdr);
    hts_close(out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    hts_set_log_level(HTS_LOG_OFF);

    md5_oracle(data, size);

    uint8_t *copy = malloc(size ? size : 1);
    if (copy == NULL) abort();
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

    htsThreadPool tp;
    tp.pool = NULL;
    tp.qsize = 0;

    switch (ht_file->format.category) {
    case sequence_data:
        tp.pool = hts_tpool_init(2);
        if (tp.pool)
            hts_set_thread_pool(ht_file, &tp);
        view_sam_pooled(ht_file);
        break;
    case variant_data:
        view_vcf(ht_file);
        break;
    default:
        break;
    }

    hts_close(ht_file);
    if (tp.pool)
        hts_tpool_destroy(tp.pool);
    return 0;
}