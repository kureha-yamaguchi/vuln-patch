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

static void hts_close_or_abort(htsFile *file) {
    if (hts_close(file) != 0) {
        abort();
    }
}

/* Open the fuzz bytes exactly like the reference harness does. */
static htsFile *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (copy == NULL) abort();
    if (size) memcpy(copy, data, size);
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return NULL;
    }
    htsFile *ht = hts_hopen(memfile, "data", "rb");
    if (ht == NULL) {
        if (hclose(memfile) != 0) abort();
        return NULL;
    }
    return ht;
}

/* Read the header, then pull records through sam_read1 ->
 * cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
 * cram_decode_slice_mt -> cram_decode_slice (slice MD5 check). */
static void drive_records(htsFile *in, int write_out) {
    samFile *out = NULL;
    if (write_out) {
        out = sam_open("/dev/null", "w");
        if (!out) abort();
    }
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        if (out) hts_close_or_abort(out);
        return;
    }
    (void) sam_hdr_count_lines(hdr, "SQ");
    if (out && sam_hdr_write(out, hdr) != 0) {
        sam_hdr_destroy(hdr);
        hts_close_or_abort(out);
        return;
    }
    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        if (out) hts_close_or_abort(out);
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
    if (out) hts_close_or_abort(out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Pass 1: the direct route, same as the reference harness. */
    htsFile *ht = open_mem(data, size);
    if (ht == NULL)
        return 0;

    int is_cram = (ht->format.format == cram);
    if (ht->format.category == sequence_data) {
        drive_records(ht, 1);
    }
    hts_close_or_abort(ht);

    if (!is_cram || size == 0)
        return 0;

    /* Pass 2: same bytes, but vary the set of required fields, which
     * changes which data series cram_dependent_data_series() decides to
     * decode and whether the reference is fetched before the slice MD5
     * check in cram_decode_slice. The selector byte is read from the
     * input without altering the stream itself. */
    ht = open_mem(data, size);
    if (ht == NULL)
        return 0;

    uint8_t sel = data[size - 1];
    int fields = SAM_SEQ;
    if (sel & 0x01) fields |= SAM_QNAME;
    if (sel & 0x02) fields |= SAM_FLAG;
    if (sel & 0x04) fields |= SAM_RNAME;
    if (sel & 0x08) fields |= SAM_POS;
    if (sel & 0x10) fields |= SAM_CIGAR;
    if (sel & 0x20) fields |= SAM_QUAL;
    if (sel & 0x40) fields |= SAM_AUX;
    if (sel & 0x80) fields |= SAM_MAPQ | SAM_RNEXT | SAM_PNEXT | SAM_TLEN;
    (void) hts_set_opt(ht, CRAM_OPT_REQUIRED_FIELDS, fields);

    if (ht->format.category == sequence_data) {
        drive_records(ht, 0);
    }
    hts_close_or_abort(ht);
    return 0;
}