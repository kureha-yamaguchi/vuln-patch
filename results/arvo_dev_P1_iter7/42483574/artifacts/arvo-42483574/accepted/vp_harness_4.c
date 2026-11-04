#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/cram.h"

/*
 * H4: cram_copy_slice route.
 *
 * The reference harness hands the raw (data,size) bytes to the CRAM reader
 * via hopen("mem:")/hts_hopen and then drives sam_read1().  We keep that
 * exact byte-to-API mapping for the main anchor so the recorded PoC remains
 * a valid seed, but we first open the same bytes as a cram_fd and drive the
 * transcode/copy path: cram_copy_slice() reads blocks via cram_read_block()
 * and decodes a slice header, trusting the file-supplied num_blocks and the
 * per-block comp/uncomp sizes -- the same under-validated size assumption
 * that underlies the original heap-buffer-overflow, reached through a
 * different public entry point (cram_external.c) that no accepted harness
 * exercises.
 *
 * num_slice is carved from the fuzz bytes and given the full range so the
 * fuzzer can drive cram_copy_slice through inconsistent slice counts.
 */

static void try_copy_path(const uint8_t *data, size_t size) {
    if (size < 1)
        return;

    /* Carve num_slice from the first byte; give libFuzzer the whole range. */
    int32_t num_slice = (int32_t)data[0];

    /* Open the fuzz bytes as an in-memory CRAM input stream. */
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return;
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

    /* Only drive the CRAM copy path when the stream is actually CRAM. */
    if (in->format.format != cram) {
        hts_close(in);
        return;
    }

    /* The CRAM header must be read before slices can be copied. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return;
    }

    /* Output to /dev/null; cram_copy_slice writes the blocks it reads. */
    htsFile *out = hts_open("/dev/null", "wc");
    if (out) {
        cram_fd *cin  = in->fp.cram;
        cram_fd *cout = out->fp.cram;
        if (cin && cout) {
            /* Propagate the input header so the output fd is usable. */
            (void) sam_hdr_write(out, hdr);
            /* Drive the sibling site: trusts num_slice and per-block sizes. */
            (void) cram_copy_slice(cin, cout, num_slice);
        }
        hts_close(out);
    }

    sam_hdr_destroy(hdr);
    hts_close(in);
}

/* Anchor: replicate the reference harness read path exactly so the recorded
 * PoC still drives sam_read1() -> cram_get_bam_seq() -> cram_decode_slice(). */
static void view_sam_read(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return;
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
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        if (out) hts_close(out);
        hts_close(in);
        return;
    }

    (void) sam_hdr_count_lines(hdr, "SQ");

    if (out && sam_hdr_write(out, hdr) == 0) {
        bam1_t *b = bam_init1();
        if (b) {
            while (sam_read1(in, hdr, b) >= 0) {
                if (sam_write1(out, hdr, b) < 0)
                    break;
            }
            bam_destroy1(b);
        }
    }

    sam_hdr_destroy(hdr);
    if (out) hts_close(out);
    hts_close(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* New route first: drive the cram_copy_slice / transcode sibling site. */
    try_copy_path(data, size);

    /* Anchor: keep the reference harness's byte-to-API mapping so the PoC
     * still reaches the original crash region through the read path. */
    view_sam_read(data, size);

    return 0;
}