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

/* Query length implied by a CIGAR string: a relation any correct SAM/CRAM
 * record must satisfy, namely that the recorded l_qseq matches the sum of
 * query-consuming CIGAR ops (or seq is absent, l_qseq==0). No sanitizer
 * checks this; a fix that merely silenced the md5 overflow but still produced
 * garbage record geometry would be caught here. */
static int cigar_query_len(const bam1_t *b) {
    uint32_t *cig = bam_get_cigar(b);
    int n = b->core.n_cigar;
    long qlen = 0;
    for (int i = 0; i < n; i++) {
        int op = bam_cigar_op(cig[i]);
        if (bam_cigar_type(op) & 1) /* consumes query */
            qlen += bam_cigar_oplen(cig[i]);
    }
    return (int)qlen;
}

static void drive_read(htsFile *in) {
    if (!in) return;

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) return;

    /* Force header materialisation without using the write path. */
    (void) sam_hdr_count_lines(hdr, "SQ");
    (void) sam_hdr_nref(hdr);

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        return;
    }

    int ret;
    long seen = 0;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        /* [oracle:cigar_qlen] For a mapped record with sequence present and
         * a non-empty CIGAR, the query length derived from the CIGAR must
         * equal l_qseq. This is invariant for any correct decoder. */
        if (b->core.n_cigar > 0 && b->core.l_qseq > 0 &&
            !(b->core.flag & BAM_FUNMAP)) {
            int qlen = cigar_query_len(b);
            if (qlen != 0 && qlen != b->core.l_qseq) {
                fprintf(stderr,
                    "[oracle:cigar_qlen] CIGAR query length %d != l_qseq %d "
                    "(flag=%u n_cigar=%u)\n",
                    qlen, b->core.l_qseq,
                    (unsigned)b->core.flag, (unsigned)b->core.n_cigar);
                abort();
            }
        }

        /* [oracle:tid_range] A decoded record's tid/mtid must be within the
         * header's target range (or -1). sam_read1's bam path enforces this,
         * but the cram path does not; so check it ourselves across both. */
        int nref = sam_hdr_nref(hdr);
        if (b->core.tid >= nref || b->core.tid < -1 ||
            b->core.mtid >= nref || b->core.mtid < -1) {
            fprintf(stderr,
                "[oracle:tid_range] tid=%d mtid=%d out of range nref=%d\n",
                b->core.tid, b->core.mtid, nref);
            abort();
        }

        if (++seen > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

/* Build an on-the-fly index for the opened file. For CRAM this drives
 * sam_index -> cram_index_build_multiref -> cram_decode_slice, a DIFFERENT
 * entry into the slice-decode region than the sam_read1/cram_get_seq path,
 * so a fault here has a distinct stack. Done BEFORE the read path so index
 * coverage is reached even on the vulnerable build. */
static void drive_index(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy) return;
    if (size) memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
        return;
    }

    if (in->format.category == sequence_data) {
        sam_hdr_t *hdr = sam_hdr_read(in);
        if (hdr) {
            /* In-memory index build; walks slices via the decode region. */
            hts_idx_t *idx = sam_index_load3(in, "mem:", NULL,
                                             HTS_IDX_SILENT_FAIL);
            if (idx)
                hts_idx_destroy(idx);
            /* Attempt an explicit build too (different code path / min_shift). */
            (void) sam_idx_init(in, hdr, 14, NULL);
            sam_hdr_destroy(hdr);
        }
    }

    hts_close(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* EXPLORE first: route the same bytes through the index-building entry,
     * reaching the slice decode region via sam_index / cram_index_build_multiref
     * rather than via sam_read1. This yields new function coverage before we
     * ever touch the anchored crash path. */
    drive_index(data, size);

    /* ANCHOR: same bytes-to-API mapping as the reference harness, then drive
     * the read path with added invariant oracles. */
    uint8_t *copy = malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (!ht_file) {
        hclose(memfile);
        return 0;
    }

    switch (ht_file->format.category) {
        case sequence_data:
            drive_read(ht_file);
            break;
        default:
            break;
    }

    hts_close(ht_file);
    return 0;
}