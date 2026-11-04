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

/* Anchor path: identical byte-to-API mapping as the reference harness.
 * This drives (data,size) through hts_hopen -> sam_read1 -> cram_get_bam_seq
 * -> cram_next_slice -> cram_decode_slice_mt -> cram_decode_slice -> md5_update.
 */
static void decode_from_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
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

    samFile *out = sam_open("/dev/null", "w");
    if (!out) {
        hts_close(in);
        return;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        sam_close(out);
        hts_close(in);
        return;
    }

    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b) {
        /* Same read loop as the reference harness: this is the PoC anchor. */
        while (sam_read1(in, hdr, b) >= 0) {
            if (sam_write1(out, hdr, b) < 0)
                break;
        }
        bam_destroy1(b);
    }

    sam_hdr_destroy(hdr);
    sam_close(out);
    hts_close(in);
}

/* New route (H3): build a CRAM index over the SAME bytes.  Index building for
 * CRAM walks the containers/slices and, for multi-reference slices
 * (ref_seq_id == -2), calls cram_index_slice -> cram_index_build_multiref ->
 * cram_decode_slice, re-running the same span-derived reference read / md5
 * path on header fields that were never range-checked against the block size.
 * This reaches cram_index_build_multiref, which no accepted harness exercises.
 */
static void build_index_route(const uint8_t *data, size_t size) {
    /* Index building needs a named, seekable file. Use a unique temp path. */
    char path[64];
    snprintf(path, sizeof(path), "/tmp/htsfuzz_%d.cram", (int)getpid());

    FILE *f = fopen(path, "wb");
    if (!f)
        return;
    if (size)
        fwrite(data, 1, size, f);
    fclose(f);

    htsFile *in = hts_open(path, "rb");
    if (in) {
        if (in->format.category == sequence_data &&
            in->format.format == cram) {
            char idx_path[80];
            snprintf(idx_path, sizeof(idx_path), "%s.crai", path);
            /* min_shift 0 -> CRAM .crai index build; walks slices and
             * dispatches multiref slices into cram_index_build_multiref. */
            (void) sam_index_build3(path, idx_path, 0, 1);
            unlink(idx_path);
        }
        hts_close(in);
    }

    unlink(path);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > (1u << 20))
        return 0;

    /* Open the NEW route first so that on the fixed build (where the known
     * decode crash is gone) the index-build path still runs and the fuzzer
     * can explore cram_index_build_multiref from here. */
    build_index_route(data, size);

    /* Anchor: reproduce the original decode path with the exact reference
     * byte-to-API mapping so the recorded PoC remains a valid seed. */
    decode_from_mem(data, size);

    return 0;
}