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
 * H4: cram_index_build_multiref route.
 *
 * Root cause under analysis: cram_decode_slice hashes a reference region of
 * length ref_seq_span starting at ref_seq_start without validating the span
 * against the actual size of the block supplying reference bytes.
 *
 * The already-accepted harnesses reach cram_decode_slice via the decode path
 * (sam_read1 -> cram_get_bam_seq -> cram_next_slice -> cram_decode_slice_mt).
 *
 * This harness opens a DIFFERENT route: the CRAM index-build path.
 *   sam_index_build3 -> ... -> cram_index_slice -> cram_index_build_multiref
 *   -> cram_decode_slice -> (hts_md5_update)
 *
 * On a multiref container (ref_seq_id == -2) the index builder decodes the
 * slice via cram_decode_slice, which performs the same ref_seq_start/span
 * reference handling. To make that branch realistic we must hand the library
 * a genuine, seekable CRAM file (not an in-memory bogus path), because the
 * index builder reads the file by name through BGZF/hFILE and needs a real
 * backing store with working seeks.
 *
 * We write the fuzz bytes verbatim (same bytes-to-API mapping as the seed:
 * the raw file content IS the CRAM stream) to a temp file, then invoke
 * sam_index_build3 on it. This drives the untrusted slice-header fields
 * (ref_seq_id, ref_seq_start, ref_seq_span, ref_base_id) straight into the
 * multiref index decode path.
 *
 * sam_index_build3 is NOT called by any accepted harness in the way required
 * to reach cram_index_build_multiref off a real file; sam_index (the memory
 * path) was used, but the on-disk index-build route through a named CRAM
 * file is distinct and exercises cram_index_build_multiref.
 */

static int write_tmp(const char *path, const uint8_t *data, size_t size) {
    FILE *f = fopen(path, "wb");
    if (!f)
        return -1;
    if (size && fwrite(data, 1, size, f) != size) {
        fclose(f);
        return -1;
    }
    if (fclose(f) != 0)
        return -1;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        hts_set_log_level(HTS_LOG_OFF);
        inited = 1;
    }

    /* Need at least the CRAM magic for the format probe to succeed. */
    if (size < 8 || size > (1u << 20))
        return 0;

    /* Carve an index-build knob from the first byte without constraining the
     * CRAM stream bytes themselves (they are written verbatim).  min_shift
     * selects between .bai-style (0) and .csi-style (>0) index builds, giving
     * the fuzzer two distinct code paths through the slice iterator. */
    int min_shift = (data[0] & 1) ? 14 : 0;

    char tmpl[] = "/tmp/htscram_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
        return 0;
    close(fd);

    if (write_tmp(tmpl, data, size) != 0) {
        unlink(tmpl);
        return 0;
    }

    /* Open the on-disk file through the normal public API.  This reads the
     * header and establishes the cram_fd needed by the index builder. */
    htsFile *in = hts_open(tmpl, "rb");
    if (!in) {
        unlink(tmpl);
        return 0;
    }

    if (in->format.format != cram) {
        /* Not a CRAM file: this harness only exercises the CRAM index route. */
        hts_close(in);
        unlink(tmpl);
        return 0;
    }

    /* Read the header first; the index builder relies on an initialised
     * header for reference bookkeeping. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        unlink(tmpl);
        return 0;
    }

    /* Force header parsing (mirrors reference harness behaviour). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    /* Close the read handle; sam_index_build3 opens the file by name itself
     * and walks every container/slice, decoding multiref (ref_seq_id==-2)
     * slices through cram_index_build_multiref -> cram_decode_slice.  Passing
     * NULL for the output index path lets the library derive it. */
    sam_hdr_destroy(hdr);
    hts_close(in);

    /* Build .csi (min_shift>0) or .bai (min_shift==0) style index on disk.
     * This is the new route into cram_index_build_multiref. */
    (void) sam_index_build3(tmpl, NULL, min_shift, 1);

    /* Clean up any index file the builder may have produced plus the data. */
    {
        char idx[sizeof(tmpl) + 8];
        snprintf(idx, sizeof(idx), "%s.crai", tmpl);
        unlink(idx);
        snprintf(idx, sizeof(idx), "%s.csi", tmpl);
        unlink(idx);
        snprintf(idx, sizeof(idx), "%s.bai", tmpl);
        unlink(idx);
    }
    unlink(tmpl);

    return 0;
}