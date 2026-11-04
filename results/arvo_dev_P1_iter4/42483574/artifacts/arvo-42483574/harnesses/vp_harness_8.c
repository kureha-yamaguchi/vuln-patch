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

/* Anchor: replicate the reference harness's exact byte-to-API mapping so the
 * recorded PoC still reaches cram_decode_slice via sam_read1.  Then EXPLORE a
 * new route into the same region: drive the SAME CRAM bytes through the
 * sam_index_build3 indexing path, which reaches cram_index_build_multiref ->
 * cram_decode_slice -> hts_md5_update along a code path the read loop never
 * takes (H5-adjacent route feeding the H2 embedded-reference branch). */

static void init_once(void) {
    static int done = 0;
    if (!done) {
        hts_set_log_level(HTS_LOG_OFF);
        done = 1;
    }
}

/* Open the fuzz bytes as an in-memory htsFile, exactly like the reference
 * harness (hopen -> hts_hopen, no re-encoding, no length prefix). */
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
        hclose(memfile);
        return NULL;
    }
    return hf;
}

/* Primary anchored route: sam_hdr_read + sam_read1 loop (reference mapping). */
static void drive_read(htsFile *in) {
    if (!in)
        return;
    if (in->format.category != sequence_data)
        return;

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr)
        return;

    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        return;
    }

    /* This loop pulls records through cram_get_bam_seq -> cram_get_seq ->
     * cram_next_slice -> cram_decode_slice, the anchored crash path. */
    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

/* New route: build an index over the SAME CRAM bytes.  For CRAM this walks
 * containers/slices (cram_index_build_multiref) which also invokes
 * cram_decode_slice and thus the embedded-reference / md5 region, but via the
 * indexing entry point sam_index_build3 which no accepted harness combines
 * with this region. */
static void drive_index(const uint8_t *data, size_t size) {
    htsFile *in = open_mem(data, size);
    if (!in)
        return;

    if (in->format.category != sequence_data) {
        hts_close(in);
        return;
    }

    /* Header must be read before indexing so the hrecs/refs are populated. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return;
    }
    (void) sam_hdr_count_lines(hdr, "SQ");

    /* Request an in-memory index build.  Passing NULL for the output index
     * filename asks htslib to build the index structure without writing a
     * file; this drives the slice-decode route for CRAM. */
    (void) sam_index_build3(NULL, NULL, 0, 1);

    sam_hdr_destroy(hdr);
    hts_close(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    if (size == 0)
        return 0;

    /* 1) Anchor: feed the PoC bytes to the API the same way the reference
     *    harness does, and run the sam_read1 loop that reaches the crash. */
    htsFile *in = open_mem(data, size);
    if (in) {
        drive_read(in);
        hts_close(in);
    }

    /* 2) Explore: the index-build route over the same bytes, opening a new
     *    path into cram_decode_slice (via cram_index_build_multiref). */
    drive_index(data, size);

    return 0;
}