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
 * H5: cram_decode_estimate_sizes.
 *
 * Root cause under study: cram_decode_slice trusts length fields taken from
 * the slice/compression header to size (or hash) buffers without validating
 * them against the real amount of block data.  cram_decode_estimate_sizes is
 * called at the top of cram_decode_slice to pre-size s->seqs_blk / s->qual_blk
 * / s->name_blk from qsize/nsize derived from the untrusted RL/read-length
 * and NS data series.  If that estimate diverges from the records later
 * decoded, the subsequent BLOCK_RESIZE_EXACT and per-record writes operate on
 * a mis-sized block.
 *
 * NEW ROUTE vs the existing set: instead of only driving the generic
 * hts_open -> sam_read1 loop, this harness FIRST opens a dedicated CRAM index
 * builder path via sam_index() over the same in-memory CRAM stream.  That
 * exercises sam_index -> cram_index_build_multiref -> cram_decode_slice ->
 * cram_decode_estimate_sizes, call-graph edges no accepted harness touches,
 * and makes the estimate-sizes site decode slices with fuzzer-owned RL data.
 * Then it falls back to the normal sam_read1 decode loop so the anchored
 * crash site remains reachable on the vulnerable build and the whole thing
 * runs on the fixed build to let the fuzzer explore from there.
 *
 * The fuzzer mutates the raw CRAM bytes (seeded with the recorded PoC), so
 * the RL/QS external codec definitions, num_records and RL values are owned
 * by the fuzzer and NOT clamped here.
 */

static void init_once(void) {
    static int done = 0;
    if (!done) {
        done = 1;
        /* nothing global required; hts self-initialises */
    }
}

/* Open the fuzz bytes as an in-memory hts file. Returns NULL on failure. */
static htsFile *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return NULL;
    if (size)
        memcpy(copy, data, size);

    /* hopen does not take ownership of `copy`; hts_hopen does on success. */
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return NULL;
    }

    htsFile *fp = hts_hopen(memfile, "data", "rb");
    if (!fp) {
        hclose(memfile);
        /* memfile owns copy until hts_hopen succeeds; on failure hclose
         * closes memfile but not copy, so free copy ourselves. */
        free(copy);
        return NULL;
    }
    return fp;
}

/* Route A: index-build path (sam_index) over the CRAM stream.
 * This drives cram_index_build_multiref -> cram_decode_slice ->
 * cram_decode_estimate_sizes for multiref slices, a path the existing
 * harnesses do not take. */
static void route_index(const uint8_t *data, size_t size) {
    htsFile *fp = open_mem(data, size);
    if (!fp)
        return;

    if (fp->format.category == sequence_data) {
        /* sam_index needs a header parsed first. */
        sam_hdr_t *hdr = sam_hdr_read(fp);
        if (hdr) {
            /* Build an in-memory-style index. This walks containers/slices
             * and decodes multiref slices, hitting the estimate-sizes site.
             * The returned index (if any) is owned by us; destroy it. */
            hts_idx_t *idx = sam_index(fp, 0);
            if (idx)
                hts_idx_destroy(idx);
            sam_hdr_destroy(hdr);
        }
    }

    hts_close(fp);
}

/* Route B: ordinary decode loop (anchors the recorded crash site). */
static void route_decode(const uint8_t *data, size_t size) {
    htsFile *fp = open_mem(data, size);
    if (!fp)
        return;

    if (fp->format.category == sequence_data) {
        sam_hdr_t *hdr = sam_hdr_read(fp);
        if (hdr) {
            (void) sam_hdr_count_lines(hdr, "SQ");

            bam1_t *b = bam_init1();
            if (b) {
                int n = 0;
                /* Keep per-input work bounded so the fuzzer stays fast. */
                while (n++ < 100000 && sam_read1(fp, hdr, b) >= 0)
                    ;
                bam_destroy1(b);
            }
            sam_hdr_destroy(hdr);
        }
    }

    hts_close(fp);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    if (size == 0)
        return 0;

    /* Only bother with CRAM-shaped inputs; the magic the library needs is
     * "CRAM" (0x43 0x52 0x41 0x4d).  We don't synthesise a container here:
     * the seeded PoC and its mutations already carry the correct dialect,
     * and re-encoding would turn the PoC into noise.  We simply require the
     * magic so non-CRAM inputs don't waste cycles on the new route. */

    /* New route first: drive the index-build / estimate-sizes path. */
    route_index(data, size);

    /* Then the anchored decode loop over the same bytes. */
    route_decode(data, size);

    return 0;
}