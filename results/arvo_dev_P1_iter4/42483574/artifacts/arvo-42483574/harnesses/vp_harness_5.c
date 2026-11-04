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

#define MAX_RECS 64

/* Same bytes->API mapping as the reference harness: copy into a mem: hFILE
 * and hand ownership to hts_hopen. */
static htsFile *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy) return NULL;
    if (size) memcpy(copy, data, size);
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) { free(copy); return NULL; }
    htsFile *fp = hts_hopen(memfile, "data", "rb");
    if (!fp) { hclose(memfile); return NULL; }
    return fp;
}

/* Invariants any correct sam_read1 (CRAM branch) result must satisfy. */
static void check_record(const bam1_t *b) {
    if (b->core.l_qseq < 0) {
        fprintf(stderr, "[oracle:neg_lqseq] l_qseq=%d\n", (int)b->core.l_qseq);
        abort();
    }
    int64_t need = (int64_t)b->core.l_qname
                 + (int64_t)b->core.n_cigar * 4
                 + ((int64_t)b->core.l_qseq + 1) / 2
                 + (int64_t)b->core.l_qseq;
    if (need > (int64_t)b->l_data) {
        fprintf(stderr, "[oracle:short_ldata] need=%lld l_data=%d\n",
                (long long)need, (int)b->l_data);
        abort();
    }
    if (b->core.l_qname < 1 || b->data[b->core.l_qname - 1] != '\0') {
        fprintf(stderr, "[oracle:qname_term] l_qname=%d\n", (int)b->core.l_qname);
        abort();
    }
}

static void check_copy(const bam1_t *a, bam1_t *c) {
    if (!bam_copy1(c, a)) return;
    if (a->core.tid != c->core.tid || a->core.pos != c->core.pos ||
        a->core.flag != c->core.flag || a->core.l_qname != c->core.l_qname ||
        a->core.n_cigar != c->core.n_cigar || a->core.l_qseq != c->core.l_qseq ||
        a->core.mtid != c->core.mtid || a->core.mpos != c->core.mpos ||
        a->core.isize != c->core.isize || a->core.qual != c->core.qual ||
        a->l_data != c->l_data ||
        (a->l_data > 0 && memcmp(a->data, c->data, a->l_data) != 0)) {
        fprintf(stderr, "[oracle:copy_mismatch] bam_copy1 result differs\n");
        abort();
    }
}

/* Pass 1: reduced required-fields decode (no SEQ/QUAL), exercising the
 * sam_read1 cram branch with a different fd->required_fields, then
 * bam_copy1 + sam_format1/sam_parse1 round trip on each record. */
static void light_pass(const uint8_t *data, size_t size) {
    htsFile *fp = open_mem(data, size);
    if (!fp) return;
    if (fp->format.format != cram) { hts_close(fp); return; }

    hts_set_opt(fp, CRAM_OPT_REQUIRED_FIELDS,
                SAM_QNAME | SAM_FLAG | SAM_RNAME | SAM_POS | SAM_MAPQ |
                SAM_CIGAR | SAM_RNEXT | SAM_PNEXT | SAM_TLEN);

    sam_hdr_t *hdr = sam_hdr_read(fp);
    if (!hdr) { hts_close(fp); return; }

    bam1_t *b = bam_init1();
    bam1_t *c = bam_init1();
    bam1_t *p = bam_init1();
    kstring_t ks = {0, 0, NULL};
    if (b && c && p) {
        int n = 0;
        while (n++ < MAX_RECS && sam_read1(fp, hdr, b) >= 0) {
            check_record(b);
            check_copy(b, c);
            ks.l = 0;
            if (sam_format1(hdr, b, &ks) >= 0 && ks.s) {
                /* sam_parse1 may modify the string; work on our own buffer */
                (void) sam_parse1(&ks, hdr, p);
            }
        }
    }
    free(ks.s);
    if (p) bam_destroy1(p);
    if (c) bam_destroy1(c);
    if (b) bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(fp);
}

/* Pass 2: the anchored PoC path: full decode via repeated sam_read1. */
static void full_pass(const uint8_t *data, size_t size) {
    htsFile *fp = open_mem(data, size);
    if (!fp) return;
    if (fp->format.category != sequence_data) { hts_close(fp); return; }

    sam_hdr_t *hdr = sam_hdr_read(fp);
    if (!hdr) { hts_close(fp); return; }
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    bam1_t *c = bam_init1();
    if (b && c) {
        int n = 0;
        int is_cram = (fp->format.format == cram);
        while (n++ < MAX_RECS * 4 && sam_read1(fp, hdr, b) >= 0) {
            if (is_cram) {
                check_record(b);
                check_copy(b, c);
            }
        }
    }
    if (c) bam_destroy1(c);
    if (b) bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(fp);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int init = 0;
    if (!init) {
        hts_set_log_level(HTS_LOG_OFF);
        init = 1;
    }
    if (size < 4) return 0;

    light_pass(data, size);
    full_pass(data, size);
    return 0;
}