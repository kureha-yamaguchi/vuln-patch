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
 * H5 route: drive the PoC CRAM bytes into the CRAM slice-decode region via
 * two distinct public entry points so the fuzzer explores routes the plain
 * read loop does not:
 *   (A) the straight sam_read1() decode loop (anchors the recorded PoC's
 *       byte-to-API mapping exactly, as in the reference harness), and
 *   (B) the index-build path (sam_index_build3 with min_shift=0 -> CRAI),
 *       which walks the container/slice headers through a different caller
 *       chain and re-exercises the same unvalidated ref_seq_span /
 *       num_blocks trust that the copy/transcode site also relies on.
 *
 * Both are fed (data,size) with no re-encoding, so the recorded PoC remains
 * a valid crashing seed.
 */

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

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (!ht_file) {
        if (hclose(memfile) != 0) {
            /* leaked, but do not abort on teardown of a rejected input */
        }
        return NULL;
    }
    return ht_file;
}

/* Route A: plain decode loop. Keeps the reference harness byte mapping so the
 * recorded PoC still drives cram_get_bam_seq -> cram_decode_slice -> md5. */
static void route_read_loop(const uint8_t *data, size_t size) {
    htsFile *in = open_mem(data, size);
    if (!in)
        return;

    if (in->format.category != sequence_data) {
        hts_close(in);
        return;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return;
    }

    /* Force header parse, matching the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b) {
        while (sam_read1(in, hdr, b) >= 0)
            ;
        bam_destroy1(b);
    }

    sam_hdr_destroy(hdr);
    hts_close(in);
}

/* Route B: index-build path. Re-opens the SAME bytes and runs the on-the-fly
 * CRAM index builder, which walks every container and slice header (trusting
 * the same ref_seq_start/ref_seq_span/num_blocks fields) through a different
 * public API than the decode loop. Uses an in-memory output so no temp file. */
static void route_index_build(const uint8_t *data, size_t size) {
    htsFile *in = open_mem(data, size);
    if (!in)
        return;

    if (in->format.format != cram) {
        hts_close(in);
        return;
    }

    /* Header must be read before index build walks the data blocks. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return;
    }

    /* min_shift == 0 selects the CRAM-native .crai index path, which exercises
     * cram_index_build / multiref slice walking on the unvalidated headers. */
    (void) sam_index_build3(in->fn ? in->fn : "mem:idx.cram",
                            "/dev/null", 0, 1);

    sam_hdr_destroy(hdr);
    hts_close(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Anchor: feed the PoC bytes to the decode loop exactly as the reference
     * harness does, guaranteeing the recorded crash path is reachable. */
    route_read_loop(data, size);

    /* Explore: same bytes through the index-build walk of the slice headers. */
    route_index_build(data, size);

    return 0;
}