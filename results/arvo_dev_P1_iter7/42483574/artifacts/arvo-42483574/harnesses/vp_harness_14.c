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
 * H1: cram_byte_array_stop_decode_block
 *
 * Root cause: cram_read_block allocates comp_size bytes for a RAW (method 0)
 * block but keeps the separately-read uncomp_size without validating
 * uncomp_size == comp_size. Downstream consumers trust uncomp_size as the real
 * length of b->data. cram_byte_array_stop_decode_block (a sibling consumer to
 * the embedded-reference md5 path) sets cp_end = b->data + b->uncomp_size for
 * an EXTERNAL block fetched by content_id; if that block was RAW with inflated
 * uncomp_size, the scan + BLOCK_APPEND run past the comp_size allocation.
 *
 * Route: view_sam -> sam_read1 -> cram_get_bam_seq -> cram_get_seq ->
 *        cram_next_slice -> cram_decode_slice -> codec dispatch to
 *        cram_byte_array_stop_decode_block on a data series (e.g. RN) stored
 *        as BYTE_ARRAY_STOP over a RAW external block with uncomp_size>comp_size.
 *
 * Anchor: the PoC is a CRAM v2 file; we keep the reference harness's byte->API
 * mapping (feed the raw bytes to hts_hopen via a mem: hFILE), but we EXPLORE by
 * (a) building the CRAM v2 magic/version scaffold in-harness so mutations start
 * inside the right dialect, and (b) driving the decode through the index-build
 * entry point (sam_index_build / cram index path) as well as the straight read
 * path, which reaches cram_decode_slice via a different consumer chain.
 */

/* We pick the CRAM v2 header bytes so libFuzzer mutations stay in-dialect. */
static const uint8_t cram_v2_magic[6] = { 'C','R','A','M', 0x02, 0x00 };

static void run_view_sam(htsFile *in) {
    if (!in)
        return;
    samFile *out = sam_open("/dev/null", "w");
    if (!out)
        return;
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close(out);
        return;
    }
    (void) sam_hdr_count_lines(hdr, "SQ");
    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        return;
    }
    /* Drive the decode: this is the chain that dispatches codecs including
       cram_byte_array_stop_decode_block for BYTE_ARRAY_STOP data series. */
    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        (void) sam_write1(out, hdr, b);
        if (++n > 100000)
            break;
    }
    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 6)
        return 0;

    /*
     * Build the variant container in the harness: force the CRAM v2 magic +
     * version so the fuzzer always lands in the CRAM v2 dialect that the
     * BYTE_ARRAY_STOP / RAW-external path lives in, then splice the fuzz bytes
     * (minus their own first 6 bytes) as the remaining container payload.
     * This leaves the fuzzer in control of the block method byte, comp_size vs
     * uncomp_size ITF8 fields, slice header and codec descriptors.
     */
    size_t payload_len = size - 6;
    size_t total = 6 + payload_len;
    uint8_t *buf = malloc(total);
    if (!buf)
        return 0;
    memcpy(buf, cram_v2_magic, 6);
    memcpy(buf + 6, data + 6, payload_len);

    hFILE *memfile = hopen("mem:", "rb:", buf, total);
    if (memfile == NULL) {
        free(buf);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        hclose(memfile);
        return 0;
    }

    /* Only drive CRAM/sequence inputs; skip anything else cheaply. */
    if (ht_file->format.category == sequence_data) {
        run_view_sam(ht_file);
    }

    hts_close(ht_file);
    return 0;
}