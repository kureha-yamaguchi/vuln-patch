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

#define MAX_RECS 4096

/* Open the raw fuzz bytes exactly the way the reference harness does. */
static htsFile *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy) return NULL;
    memcpy(copy, data, size);
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return NULL;
    }
    htsFile *fp = hts_hopen(memfile, "data", "rb");
    if (!fp) {
        (void) hclose(memfile);
        return NULL;
    }
    return fp;
}

/* Invariant any correct cram_to_bam must uphold: the variable-length part
 * of the bam record actually holds qname, cigar, packed seq and qual. */
static void check_record(const bam1_t *b) {
    if (b->core.l_qseq < 0) {
        fprintf(stderr, "[oracle:neg_lqseq] l_qseq=%d\n", (int)b->core.l_qseq);
        abort();
    }
    int64_t need = (int64_t)b->core.l_qname
                 + 4 * (int64_t)b->core.n_cigar
                 + ((int64_t)b->core.l_qseq + 1) / 2
                 + (int64_t)b->core.l_qseq;
    if (need > (int64_t)b->l_data) {
        fprintf(stderr, "[oracle:short_ldata] need=%lld l_data=%d\n",
                (long long)need, (int)b->l_data);
        abort();
    }
}

/* Route H4: skip the MD5 verification so decode proceeds into cram_to_bam
 * with the fuzzer-controlled read lengths, then render seq/qual. */
static void cram_to_bam_pass(const uint8_t *data, size_t size, uint8_t knob) {
    htsFile *fp = open_mem(data, size);
    if (!fp) return;
    if (fp->format.format != cram) {
        hts_close(fp);
        return;
    }

    int req = SAM_SEQ | SAM_QUAL | SAM_QNAME | SAM_FLAG | SAM_POS | SAM_CIGAR;
    if (knob & 0x02) req |= SAM_AUX;
    if (knob & 0x04) req |= SAM_RNAME | SAM_MAPQ;
    if (knob & 0x08) req |= SAM_RNEXT | SAM_PNEXT | SAM_TLEN;
    if (knob & 0x10) req |= SAM_RGAUX;

    (void) hts_set_opt(fp, CRAM_OPT_IGNORE_MD5, 1);
    (void) hts_set_opt(fp, CRAM_OPT_DECODE_MD, (knob & 0x01) ? 1 : 0);
    (void) hts_set_opt(fp, CRAM_OPT_REQUIRED_FIELDS, req);

    sam_hdr_t *hdr = sam_hdr_read(fp);
    if (!hdr) {
        hts_close(fp);
        return;
    }
    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(fp);
        return;
    }
    kstring_t ks = {0, 0, NULL};
    int n = 0;
    while (n++ < MAX_RECS && sam_read1(fp, hdr, b) >= 0) {
        check_record(b);
        ks.l = 0;
        (void) sam_format1(hdr, b, &ks);
    }
    free(ks.s);
    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(fp);
}

/* Anchored pass: same as the reference harness's sam path (default options,
 * so the MD5 path is active), but writing via sam_write1. */
static void anchor_pass(const uint8_t *data, size_t size) {
    htsFile *fp = open_mem(data, size);
    if (!fp) return;
    if (fp->format.category != sequence_data) {
        hts_close(fp);
        return;
    }
    sam_hdr_t *hdr = sam_hdr_read(fp);
    if (!hdr) {
        hts_close(fp);
        return;
    }
    (void) sam_hdr_count_lines(hdr, "SQ");
    samFile *out = sam_open("/dev/null", "w");
    if (out && sam_hdr_write(out, hdr) != 0) {
        hts_close(out);
        out = NULL;
    }
    bam1_t *b = bam_init1();
    if (b) {
        int n = 0;
        while (n++ < MAX_RECS && sam_read1(fp, hdr, b) >= 0) {
            if (out && sam_write1(out, hdr, b) < 0)
                break;
        }
        bam_destroy1(b);
    }
    if (out) hts_close(out);
    sam_hdr_destroy(hdr);
    hts_close(fp);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int init = 0;
    if (!init) {
        hts_set_log_level(HTS_LOG_OFF);
        init = 1;
    }
    if (size < 4)
        return 0;

    uint8_t knob = data[size - 1];

    /* New route first: MD5 bypassed, decode -> cram_to_bam -> sam_format1. */
    cram_to_bam_pass(data, size, knob);

    /* Then the anchored default-options read loop. */
    anchor_pass(data, size);
    return 0;
}