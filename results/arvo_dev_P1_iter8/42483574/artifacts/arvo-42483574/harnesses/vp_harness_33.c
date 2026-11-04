#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/* CRAM magic that makes hts_hopen take the cram branch; version 2.0
 * matches the recorded PoC dialect (CRAM\x02\x00...). The fuzzer owns
 * everything after the fixed prefix, so it can mutate the compression
 * header's RL/QS external codec definitions, num_records and the RL
 * data series that cram_decode_estimate_sizes reads to preallocate
 * seqs_blk/qual_blk. An underestimate there is the H5 sibling. */
static const unsigned char cram_prefix[] = { 'C', 'R', 'A', 'M', 0x02, 0x00 };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        hts_set_log_level(HTS_LOG_OFF);
        inited = 1;
    }

    /* Carve a controlling byte up front that selects the required-fields
     * mode we drive into the decoder.  This changes which data series
     * cram_decode must actually decode versus what the estimate sized,
     * exercising the RL/QS mismatch along different branches. */
    int mode_sel = 0;
    const uint8_t *payload = data;
    size_t payload_len = size;
    if (size >= 1) {
        mode_sel = data[0];
        payload = data + 1;
        payload_len = size - 1;
    }

    /* Build the CRAM container in-harness: fixed magic+version then the
     * fuzz payload spliced directly in as the container/compression-header
     * body (num_records, RL/QS codec defs, read-length series).  No
     * re-encoding of the payload: the recorded PoC (which already begins
     * CRAM\x02\x00...) stays a valid seed because we overlay the same
     * magic. */
    size_t total;
    uint8_t *buf;
    if (payload_len >= sizeof(cram_prefix) &&
        memcmp(payload, cram_prefix, sizeof(cram_prefix)) == 0) {
        /* Payload already carries the magic (e.g. the seed PoC): pass
         * it through unchanged so the anchored bytes-to-API mapping is
         * preserved exactly. */
        total = payload_len;
        buf = malloc(total ? total : 1);
        if (!buf)
            return 0;
        memcpy(buf, payload, total);
    } else {
        total = sizeof(cram_prefix) + payload_len;
        buf = malloc(total);
        if (!buf)
            return 0;
        memcpy(buf, cram_prefix, sizeof(cram_prefix));
        if (payload_len)
            memcpy(buf + sizeof(cram_prefix), payload, payload_len);
    }

    hFILE *memfile = hopen("mem:", "rb:", buf, total);
    if (memfile == NULL) {
        free(buf);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "cram_data", "rb");
    if (in == NULL) {
        hclose(memfile);
        return 0;
    }

    /* NEW ROUTE: force a set of required fields that compels the decoder
     * to materialise sequence+quality (RL-driven) data, so the
     * cram_decode_estimate_sizes preallocation is actually consumed by
     * the subsequent per-record decode.  Give libFuzzer the whole range
     * of field masks via mode_sel rather than clamping to a safe set. */
    int req;
    switch (mode_sel & 7) {
        case 0: req = SAM_SEQ; break;
        case 1: req = SAM_QUAL; break;
        case 2: req = SAM_SEQ | SAM_QUAL; break;
        case 3: req = SAM_SEQ | SAM_QUAL | SAM_RNAME | SAM_POS; break;
        case 4: req = SAM_QNAME | SAM_SEQ | SAM_QUAL; break;
        case 5: req = INT_MAX; break; /* all fields */
        case 6: req = SAM_AUX | SAM_SEQ | SAM_QUAL; break;
        default: req = SAM_SEQ | SAM_QUAL | SAM_CIGAR; break;
    }
    hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, req);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close(in);
        return 0;
    }

    /* Force header parsing. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    /* Open an output CRAM/SAM writer so we also drive sam_write1 on the
     * decoded records (a region function this set has not exercised),
     * keeping the estimate-driven seqs/qual buffers live on the write
     * side too. */
    samFile *out = sam_open("/dev/null", "w");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        if (out) sam_close(out);
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    long guard = 0;
    int r;
    /* Drive the full sam_read1 -> cram_get_bam_seq -> cram_next_slice ->
     * cram_decode_slice -> cram_decode_estimate_sizes chain.  The RL /
     * read-length series and num_records carved from the payload decide
     * whether the estimate matches the records later decoded. */
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        /* Touch decoded fields so the compiler cannot elide the work and
         * so any length mismatch between the estimate and the real
         * sequence/quality buffers is actually walked. */
        if (b->core.l_qseq > 0) {
            volatile uint8_t sink = 0;
            const uint8_t *seq = bam_get_seq(b);
            const uint8_t *qual = bam_get_qual(b);
            int n = b->core.l_qseq;
            for (int i = 0; i < n; i++) {
                sink ^= bam_seqi(seq, i);
                sink ^= qual[i];
            }
            (void) sink;
            (void) bam_endpos(b);
        }
        if (out)
            (void) sam_write1(out, hdr, b);
        if (++guard > 100000)
            break;
    }

    bam_destroy1(b);
    if (out) sam_close(out);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}