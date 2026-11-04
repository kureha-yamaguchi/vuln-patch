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

/*
 * Root-cause probe: cram_decode_slice() runs an MD5 check over the slice's
 * reference span (embedded or external) using lengths taken from the slice
 * header, against a buffer sized by cram_read_block(). If those disagree,
 * hts_md5_update() over-reads.
 *
 * The bytes-to-API mapping is the same as the reference hts_open_fuzzer, so
 * the recorded PoC is still a valid seed. Every pass keeps the MD5 check
 * live (SAM_SEQ required, MD5 not ignored). The passes differ in the CRAM
 * decode options that change how cram_decode_slice gets there.
 */

#define FULL_FIELDS 0x00000fff

static void drain_sam(htsFile *in, int write_out) {
    samFile *out = NULL;
    if (write_out) {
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
    if (!b) {
        sam_hdr_destroy(hdr);
        if (out) hts_close(out);
        return;
    }

    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        if (out && sam_write1(out, hdr, b) < 0)
            break;
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    if (out) hts_close(out);
}

static void one_pass(const uint8_t *data, size_t size, int pass, uint8_t sel) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy) abort();
    if (size) memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return;
    }

    htsFile *f = hts_hopen(memfile, "data", "rb");
    if (!f) {
        hclose(memfile);
        return;
    }

    if (f->format.category != sequence_data) {
        hts_close(f);
        return;
    }

    if (f->format.format == cram) {
        // Keep the MD5 check active in every configuration.
        hts_set_opt(f, CRAM_OPT_IGNORE_MD5, 0);
        if (pass == 0) {
            // Pass 0: all fields; MD/NM regeneration chosen by selector.
            hts_set_opt(f, CRAM_OPT_REQUIRED_FIELDS, FULL_FIELDS);
            hts_set_opt(f, CRAM_OPT_DECODE_MD, (sel & 1) ? 0 : 1);
        } else {
            // Pass 1: reduced field set that still includes SAM_SEQ.
            // This changes the dependent data series computed before the
            // MD5 check.
            int req = SAM_SEQ | SAM_RNAME | SAM_POS;
            if (sel & 2) req |= SAM_CIGAR;
            if (sel & 4) req |= SAM_QUAL;
            if (sel & 8) req |= SAM_AUX;
            if (sel & 16) req |= SAM_QNAME | SAM_FLAG | SAM_MAPQ;
            hts_set_opt(f, CRAM_OPT_REQUIRED_FIELDS, req);
            hts_set_opt(f, CRAM_OPT_DECODE_MD, (sel & 32) ? 1 : 0);
        }
    }

    drain_sam(f, pass == 0);
    hts_close(f);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // The selector comes from the trailing byte, so the leading CRAM
    // structure (the PoC anchor) stays intact.
    uint8_t sel = size ? data[size - 1] : 0;

    // Pass 0: most direct route, the same as the reference harness, with
    // explicit CRAM options.
    one_pass(data, size, 0, sel);

    // Pass 1: decode the same bytes again with a narrower field set.
    one_pass(data, size, 1, sel);

    return 0;
}