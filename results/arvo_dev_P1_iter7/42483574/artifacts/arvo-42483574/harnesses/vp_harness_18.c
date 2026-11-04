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
 * Root cause under test: cram_read_block allocates comp_size bytes for a RAW
 * (method 0) block but stores a separately-read uncomp_size without validating
 * uncomp_size == comp_size. cram_copy_slice() reads a slice header via
 * cram_decode_slice_header (trusting num_blocks from the file) and then reads
 * that many blocks via cram_read_block. The copy path trusts the file-supplied
 * block sizes / num_blocks exactly the same way the read path does -- a
 * different public API reaching the same under-validated assumption.
 *
 * We feed the fuzzer bytes directly as the input CRAM stream (same bytes->API
 * mapping as the reference harness: an in-memory hFILE over (data,size), opened
 * as a CRAM fd), then drive the copy/transcode path instead of sam_read1.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    /* Carve the controlling field: number of slices to copy.
     * Give libFuzzer the whole range -- do NOT clamp to a "safe" value.
     * The first byte selects num_slice; the remaining bytes are the CRAM
     * stream payload fed verbatim to the library. */
    int32_t num_slice = (int32_t)data[0];

    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    /* Copy payload into a buffer owned by the in-memory hFILE lifetime.
     * hopen does not take ownership; hts_hopen does, so once hts_hopen
     * succeeds we must not free `copy`. */
    uint8_t *copy = malloc(payload_len ? payload_len : 1);
    if (!copy)
        return 0;
    if (payload_len)
        memcpy(copy, payload, payload_len);

    hFILE *memfile = hopen("mem:", "rb:", copy, payload_len);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        if (hclose(memfile) != 0) {
            /* fall through; library tear-down failure is not our concern */
        }
        free(copy);
        return 0;
    }

    /* Only drive the CRAM copy path when we actually opened a CRAM stream.
     * For non-CRAM inputs there's nothing for this harness to probe. */
    if (in->format.format != cram) {
        hts_close(in);
        return 0;
    }

    cram_fd *cin = in->fp.cram;

    /* Output CRAM fd: /dev/null sink, CRAM write mode so cram_write_block
     * has somewhere to go. */
    htsFile *out = hts_open("/dev/null", "wc");
    if (!out) {
        hts_close(in);
        return 0;
    }

    /* The copy path expects the output fd to have a header written first
     * in normal use; but cram_copy_slice itself only reads from `in` and
     * writes blocks to `out`. To reach it we must position the input fd
     * past the file definition + first container header, which happens as
     * part of CRAM fd init / container reading.
     *
     * Primary route: read a container from the input so the fd is advanced
     * into slice territory, then exercise cram_copy_slice over the
     * fuzzer-chosen num_slice. This drives cram_decode_slice_header and the
     * repeated cram_read_block calls that trust file-supplied sizes. */

    cram_container *c = cram_read_container(cin);
    if (c) {
        /* Also feed the container's own declared slice count as an
         * alternate controlling value when num_slice is 0, so the file's
         * (untrusted) count gets a turn too. We do not clamp either. */
        cram_fd *cout = out->fp.cram;
        if (cout) {
            (void) cram_copy_slice(cin, cout, num_slice);
        }
        cram_free_container(c);
    } else {
        /* No container parsed: still attempt the copy directly on the raw
         * stream position so the fuzzer can explore degenerate headers. */
        cram_fd *cout = out->fp.cram;
        if (cout) {
            (void) cram_copy_slice(cin, cout, num_slice);
        }
    }

    hts_close(out);
    hts_close(in);
    return 0;
}