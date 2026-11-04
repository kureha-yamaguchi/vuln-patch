#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/cram.h"

/*
 * H5: cram_copy_slice — CRAM copy/transcode route.
 *
 * cram_copy_slice() reads a slice header block, then iterates
 * num_blocks = cram_slice_hdr_get_num_blocks(hdr) reading that many
 * blocks via cram_read_block without validating the count against the
 * real number of blocks in the container. A crafted num_blocks overruns
 * reads of subsequent blocks — the same trust-the-header assumption that
 * lets the span overrun in cram_decode_slice.
 *
 * We open the fuzz bytes as an in-memory CRAM input, obtain its cram_fd,
 * open an output CRAM sink, read a container to position the input at a
 * slice, then drive cram_copy_slice with a fuzzer-controlled slice count.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    /* First byte selects the number of slices to attempt to copy; give
     * libFuzzer the full range so it can exceed the real slice count. */
    int32_t num_slice = (int32_t)data[0];
    if (num_slice == 0)
        num_slice = 1;

    /* Payload = the rest, passed through unchanged (anchors the PoC).
     * We do not re-encode: the whole buffer is handed to hopen as the
     * CRAM stream, exactly like the reference harness. */
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
        return 0;
    }

    /* Only proceed for CRAM inputs; otherwise nothing to transcode. */
    if (in->format.format != cram) {
        hts_close(in);
        return 0;
    }

    cram_fd *cin = in->fp.cram;
    if (!cin) {
        hts_close(in);
        return 0;
    }

    /* Output CRAM sink in memory. */
    htsFile *out = hts_open("/dev/null", "wc");
    if (!out || out->format.format != cram) {
        if (out) hts_close(out);
        hts_close(in);
        return 0;
    }
    cram_fd *cout = out->fp.cram;
    if (!cout) {
        hts_close(out);
        hts_close(in);
        return 0;
    }

    /* Transfer the SAM header so cram_write_block has a valid output
     * container context. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr) {
        (void) cram_set_header(cout, hdr);
        (void) sam_hdr_write(out, hdr);
    }

    /* Position the input stream at the first container's slices by
     * reading one container header; cram_copy_slice then walks the
     * blocks/slices it reports. */
    cram_container *c = cram_read_container(cin);
    if (c) {
        /* Read the compression header block that precedes the slices so
         * the file pointer sits at the slice header, matching the state
         * cram_copy_slice expects. */
        cram_block *comp = cram_read_block(cin);

        /* Drive the vulnerable site: num_slice is fuzzer-controlled and
         * unclamped, and cram_copy_slice trusts the per-slice
         * num_blocks field from the header. */
        (void) cram_copy_slice(cin, cout, num_slice);

        if (comp)
            cram_free_block(comp);
        cram_free_container(c);
    }

    if (hdr)
        sam_hdr_destroy(hdr);

    /* Do not flush/close cout in a way that double-frees the header we
     * handed it; hts_close handles the owned structures. */
    hts_close(out);
    hts_close(in);
    return 0;
}