#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H4: cram_copy_slice route.
 *
 * Root cause: cram_read_block trusts a file-supplied uncomp_size for RAW
 * (method 0) blocks without checking uncomp_size == comp_size.  Every
 * downstream consumer over-reads.  The faulting PoC drove this through the
 * view_sam read path (sam_read1 -> cram_get_bam_seq -> ... -> cram_decode_slice).
 *
 * This harness opens a NEW ROUTE into the same under-validated block/slice
 * machinery: the transcode/copy path cram_copy_slice(in, out, num_slice),
 * which is a different public entry point in cram_external.c.  It reads blocks
 * via cram_read_block and decodes slice headers via cram_decode_slice_header,
 * trusting the slice header's num_blocks and per-block sizes exactly as the
 * crash site trusts them.  No accepted harness drives the copy path with a
 * fuzzer-owned num_slice carved from the input.
 *
 * The fuzz bytes (the mutated CRAM stream, same byte-to-API mapping as the
 * reference harness: raw (data,size) handed to hopen("mem:")) become the input
 * CRAM fd.  We carve num_slice explicitly from the first bytes and give
 * libFuzzer the whole 32-bit range so it can drive the num_blocks/size trust
 * boundary.
 */

/* Declarations from the project's cram public interface (htslib/cram.h). */
typedef struct cram_fd cram_fd;
extern int cram_copy_slice(cram_fd *in, cram_fd *out, int32_t num_slice);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need at least a few bytes to carve num_slice plus a usable CRAM stream. */
    if (size < 8)
        return 0;

    /* Carve num_slice from the first 4 bytes -- full 32-bit range, unclamped. */
    int32_t num_slice =
        (int32_t)((uint32_t)data[0]
                | ((uint32_t)data[1] << 8)
                | ((uint32_t)data[2] << 16)
                | ((uint32_t)data[3] << 24));

    /* The remainder is the CRAM stream payload, handed to the API exactly as
     * the reference harness hands (data,size) to hopen: no re-encoding. */
    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    /* --- Open the input CRAM fd from the fuzzed bytes (in-memory). --- */
    uint8_t *copy = malloc(payload_len ? payload_len : 1);
    if (!copy)
        return 0;
    memcpy(copy, payload, payload_len);

    /* hopen("mem:") takes ownership of copy. */
    hFILE *memfile = hopen("mem:", "rb:", copy, payload_len);
    if (!memfile) {
        /* ownership did NOT transfer on failure: we must free. */
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        /* hts_hopen failed: memfile (and its owned buffer) must be closed here,
         * and we must NOT free copy ourselves (hclose frees it). */
        hclose(memfile);
        return 0;
    }

    /* Only drive the copy path if the library identified this as CRAM. */
    if (in->format.format != cram) {
        hts_close(in);
        return 0;
    }

    /* --- Open a throwaway output CRAM fd. --- */
    htsFile *out = hts_open("/dev/null", "wc");
    if (!out) {
        hts_close(in);
        return 0;
    }

    /* The copy path needs a header on both ends.  Read it from the input and
     * write it to the output so the slice copy loop has a valid fd state. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr) {
        (void) sam_hdr_write(out, hdr);

        /* Drive the NEW ROUTE: transcode/copy slices.  num_slice is fuzzer
         * owned; per-block sizes come from the fuzzed stream.  This reaches
         * cram_read_block / cram_decode_slice_header over the same
         * under-validated uncomp_size / num_blocks surface as the crash site,
         * but through cram_external.c rather than the read path. */
        (void) cram_copy_slice((cram_fd *)in->fp.cram,
                               (cram_fd *)out->fp.cram,
                               num_slice);

        sam_hdr_destroy(hdr);
    }

    hts_close(out);
    hts_close(in);
    return 0;
}