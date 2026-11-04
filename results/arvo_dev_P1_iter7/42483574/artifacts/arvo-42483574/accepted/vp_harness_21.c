#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/cram.h"

/* Internal cram structures/functions used by the copy/transcode route. */
extern int cram_copy_slice(cram_fd *in, cram_fd *out, int32_t num_slice);

static void hts_close_quiet(htsFile *f) {
    if (f) hts_close(f);
}

/* Drive the CRAM copy/transcode route: cram_copy_slice reads blocks via
 * cram_read_block and cram_decode_slice_header, trusting the file-supplied
 * slice header num_blocks and the per-block comp/uncomp sizes.  A RAW block
 * with uncomp_size > comp_size therefore over-reads downstream. */
static void copy_route(const uint8_t *data, size_t size,
                       int32_t num_slice) {
    /* Build an in-memory input CRAM fd from the fuzz bytes.  hopen takes
     * ownership of the copied buffer; hts_hopen keeps it; we must NOT free
     * it ourselves and must only close via hts_close. */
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

    htsFile *in = hts_hopen(memfile, "cramcopy_in", "rb");
    if (!in) {
        /* hts_hopen failed: it did NOT take ownership, so we close the
         * hFILE, which frees the buffer it owns.  Do not free(copy). */
        hclose(memfile);
        return;
    }

    if (in->format.format != cram) {
        hts_close(in);
        return;
    }

    cram_fd *cin = in->fp.cram;

    /* Output to /dev/null as a CRAM stream (library owns it). */
    htsFile *out = hts_open("/dev/null", "wc");
    if (!out || out->format.format != cram) {
        hts_close_quiet(out);
        hts_close(in);
        return;
    }
    cram_fd *cout = out->fp.cram;

    /* Copy the header first so the output fd is in a sane state and the
     * input container machinery is primed. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr) {
        (void) sam_hdr_write(out, hdr);
        sam_hdr_destroy(hdr);
    }

    /* The fuzzer owns num_slice: give the whole range so inconsistent
     * slice-header num_blocks / block sizes are reached without clamping. */
    (void) cram_copy_slice(cin, cout, num_slice);

    hts_close(out);
    hts_close(in);
}

/* Anchor: drive the recorded PoC bytes through the exact reference mapping
 * (view_sam over the mem: CRAM fd), reaching cram_decode_slice -> md5. */
static void view_route(const uint8_t *data, size_t size) {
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
        hclose(memfile);   /* frees the buffer it owns; no free(copy) */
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
        hts_close(out);
        hts_close(in);
        return;
    }

    (void) sam_hdr_count_lines(hdr, "SQ");

    if (sam_hdr_write(out, hdr) == 0) {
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
    hts_close(out);
    hts_close(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    /* Carve num_slice for the copy route from the first byte, but let it
     * span the whole int32 range by using the remaining prefix bytes too.
     * Give libFuzzer full control of this controlling field (no clamp). */
    int32_t num_slice = 0;
    if (size >= 4) {
        num_slice = (int32_t)((uint32_t)data[0]       |
                              ((uint32_t)data[1] << 8) |
                              ((uint32_t)data[2] << 16)|
                              ((uint32_t)data[3] << 24));
    } else {
        num_slice = (int32_t)data[0];
    }

    /* NEW ROUTE FIRST: cram_copy_slice driven over the same fuzz bytes.
     * This exercises the copy/transcode consumer of under-validated
     * per-block uncomp_size, a public entry point not on the view path. */
    copy_route(data, size, num_slice);

    /* ANCHOR: reproduce the reference harness byte-to-API mapping so the
     * recorded PoC still reaches cram_decode_slice -> hts_md5_update. */
    view_route(data, size);

    return 0;
}