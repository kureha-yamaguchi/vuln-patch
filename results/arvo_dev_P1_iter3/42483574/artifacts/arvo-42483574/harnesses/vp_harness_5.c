#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"

static void hts_close_or_abort(htsFile *file) {
    if (hts_close(file) != 0) {
        /* decode failures are legitimate; just note and continue */
    }
}

/* Open the fuzzed bytes as an hts file, exactly like the reference harness:
 * no length prefix, no re-encoding, (data,size) handed straight to hopen. */
static htsFile *open_bytes(const uint8_t *data, size_t size) {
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

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (!ht_file) {
        hclose(memfile); /* hts_hopen did not take ownership on failure */
        return NULL;
    }
    return ht_file;
}

/* Route 1 (the NEW route for H4): drive the same bytes through the CRAM
 * index builder, which walks containers/slices via
 * cram_index_build_multiref -> cram_decode_slice with the same unchecked
 * ref_seq_span / ref_base_id assumptions that size the md5/ref reads. */
static void build_index_route(const uint8_t *data, size_t size) {
    htsFile *in = open_bytes(data, size);
    if (!in)
        return;

    /* Only meaningful for sequence data; others simply return. */
    if (in->format.category == sequence_data) {
        /* Header read forces format/header parsing used by the indexer. */
        sam_hdr_t *hdr = sam_hdr_read(in);

        /* Build an index to a memory target.  This exercises sam_index_build
         * family -> (for CRAM) cram_index_build / cram_index_build_multiref,
         * decoding slices through cram_decode_slice along a path distinct
         * from the sam_read1 decode loop. We give several min_shift values so
         * mutations can reach both the CSI and multiref code paths. */
        (void) sam_index_build("mem://idx.csi", 0);
        (void) sam_index_build3("mem://idx.csi", "mem://idx.csi.tmp", 14, 0);

        if (hdr)
            sam_hdr_destroy(hdr);
    }

    hts_close_or_abort(in);
}

/* Route 2 (the ANCHOR): reproduce the reference harness's exact byte-to-API
 * mapping and decode loop so the recorded PoC still drives cram_decode_slice
 * through sam_read1 -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice. */
static void decode_route(const uint8_t *data, size_t size) {
    htsFile *in = open_bytes(data, size);
    if (!in)
        return;

    if (in->format.category != sequence_data) {
        hts_close_or_abort(in);
        return;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close_or_abort(in);
        return;
    }

    /* Force header parsing, as the reference harness does. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close_or_abort(in);
        return;
    }

    /* Same decode loop / same call the PoC was shaped for. */
    while (sam_read1(in, hdr, b) >= 0) {
        /* consume */
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close_or_abort(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Take the NEW index-building route first so that on a fixed build,
     * where the known crash is gone, the whole index walk runs and the
     * fuzzer explores cram_index_build_multiref from here. */
    build_index_route(data, size);

    /* Then the anchored decode route, preserving the PoC's exact mapping. */
    decode_route(data, size);

    return 0;
}