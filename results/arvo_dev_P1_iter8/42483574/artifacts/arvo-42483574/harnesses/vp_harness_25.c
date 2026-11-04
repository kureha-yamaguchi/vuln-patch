#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H1 root cause (via a NEW route): cram_decode_slice hashes the reference
 * region sized by the slice-header ref_seq_start/ref_seq_span without
 * validating it against the embedded/fetched reference block length, so
 * hts_md5_update reads past the heap block.
 *
 * The accepted set reaches cram_decode_slice only via the read path
 * (sam_read1 -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
 *  cram_decode_slice_mt -> cram_decode_slice).
 *
 * This harness opens the INDEX-BUILD route:
 *   sam_index_build (public API)  -> sam_index -> cram_index_build_multiref
 *                                 -> cram_decode_slice  (same faulting body)
 * which is a different caller of cram_decode_slice, listed as not yet
 * exercised, and drives the same (data,size) CRAM container bytes through it.
 *
 * We keep the PoC byte->API mapping: the whole (data,size) buffer is opened
 * as a CRAM file in memory, exactly as the reference harness does, so the
 * recorded PoC remains a valid seed. We then both:
 *   (a) build an index over it (NEW route into the region), and
 *   (b) do a normal read pass (anchors the known route) afterwards.
 *
 * On the vulnerable build the index-build pass may crash in the same site
 * via the multiref decode; on the fixed build the whole harness runs and the
 * fuzzer explores the index-build route from there.
 */

static void run_index(const uint8_t *data, size_t size) {
    /* Fresh in-memory open dedicated to the index build route. */
    uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
    if (!copy)
        return;
    if (size)
        memcpy(copy, data, size);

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

    if (in->format.category != sequence_data) {
        hts_close(in);
        return;
    }

    /* Header must be read before indexing; this also forces the CRAM
     * container/compression-header parse used by the slice decode. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return;
    }

    /*
     * NEW ROUTE: build an in-memory index.  For CRAM this walks containers
     * and, for multi-reference slices (ref_seq_id == -2), drives
     * cram_index_build_multiref -> cram_decode_slice, exercising the same
     * ref_seq_start/ref_seq_span-sized MD5 path by a caller the read path
     * never uses.  We request the CSI path (min_shift > 0) to vary behaviour
     * from the default read path and to keep indexing in-memory.
     *
     * sam_index_build2 with a NULL output index name builds the index without
     * writing it to disk (in-memory), keeping the harness fast and file-free.
     */
    (void) sam_index_build2(in, NULL, 14 /* min_shift -> CSI */);

    sam_hdr_destroy(hdr);
    hts_close(in);
    /* hclose on memfile is owned by hts_close via hts_hopen semantics */
}

static void run_read(const uint8_t *data, size_t size) {
    /* Anchor the known read route so the PoC seed still reaches its site. */
    uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
    if (!copy)
        return;
    if (size)
        memcpy(copy, data, size);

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

    if (in->format.category != sequence_data) {
        hts_close(in);
        return;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return;
    }

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return;
    }

    /* Drive sam_read1 -> ... -> cram_decode_slice over all records. */
    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* NEW ROUTE FIRST: index-build drives the same CRAM bytes through
     * cram_index_build_multiref -> cram_decode_slice. */
    run_index(data, size);

    /* Then the anchored read route, so the seed still lands on its site
     * on the fixed build after the new route has been explored. */
    run_read(data, size);

    return 0;
}