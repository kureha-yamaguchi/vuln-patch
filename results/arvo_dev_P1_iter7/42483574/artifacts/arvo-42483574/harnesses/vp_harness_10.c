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
 * H7: cram_index_slice route.
 *
 * Anchor: the recorded PoC is a CRAM v2 stream whose blocks carry an
 * inflated uncomp_size (RAW method-0 block where uncomp_size > comp_size).
 * The reference harness feeds (data,size) into an in-memory hFILE opened
 * via hts_hopen and then reads records.  We keep that exact bytes->API
 * mapping for the main input so the seeded PoC stays valid.
 *
 * Divergence: instead of (only) reading records with sam_read1, we drive
 * the SAME parsed CRAM through the public index-build API,
 * sam_index_build(), which walks the container/slice structure via
 * cram_index_build -> cram_index_slice -> cram_index_build_multiref
 * -> cram_decode_slice -> hts_md5_update for multiref (ref_seq_id==-2)
 * slices.  That is a route no accepted harness takes.
 *
 * The fuzzer owns the slice-header ref fields and block sizes through the
 * raw bytes; we do not clamp them.
 */

/* sam_index_build needs a seekable, named file for the index output path,
 * so we spill the fuzz bytes to a temp file and let htslib reopen it. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 6)
        return 0;

    /* The CRAM magic is "CRAM" + major + minor.  We leave the fuzzer in
     * control of these bytes (the PoC already starts with 43 52 41 4d 02 00,
     * i.e. CRAM v2) so mutations can steer version/dialect, but we do a
     * cheap sanity gate so non-CRAM inputs are handled by the generic path
     * below rather than wasting the index route. */

    /* Write the fuzz payload to a temp file: the index builder reads the
     * container/slice layout by seeking through the file, which an in-memory
     * hFILE path also supports, but sam_index_build wants a filename to
     * place the .crai alongside. We use a unique temp path per run. */
    char tmpl[] = "/tmp/htsfuzz_craiXXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
        return 0;

    /* Write payload. */
    {
        size_t off = 0;
        while (off < size) {
            ssize_t w = write(fd, data + off, size - off);
            if (w <= 0)
                break;
            off += (size_t)w;
        }
    }
    close(fd);

    /* Open through the normal public API so format detection runs exactly
     * as in the reference harness (sequence_data -> CRAM parser). */
    htsFile *in = hts_open(tmpl, "rb");
    if (!in) {
        unlink(tmpl);
        return 0;
    }

    if (in->format.category != sequence_data) {
        hts_close(in);
        unlink(tmpl);
        return 0;
    }

    /* Read the header first; this is required before index-building and
     * forces the CRAM file definition / compression header to be parsed. */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        unlink(tmpl);
        return 0;
    }

    /* We must close the read handle before building the index from the
     * file, since sam_index_build reopens the path itself. */
    hts_close(in);
    sam_hdr_destroy(hdr);

    /*
     * NEW ROUTE: public index-build entry point.
     *
     * sam_index_build(fn, min_shift) ->
     *   (CRAM) cram_index_build -> cram_index_slice ->
     *     cram_index_build_multiref (ref_seq_id == -2) ->
     *       cram_decode_slice -> embedded-reference md5 -> hts_md5_update
     *
     * min_shift == 0 selects the native (BAI/CRAI) index; the CRAM backend
     * ignores min_shift and builds a .crai.  We let the untrusted slice
     * header ref fields and inflated block uncomp_size drive the decode.
     */
    (void) sam_index_build(tmpl, 0);

    /* Also exercise the min_shift != 0 variant on a second pass, which can
     * take a different index backend selection path. */
    (void) sam_index_build(tmpl, 14);

    /* Clean up the temp file and any index file the builder may have made. */
    {
        char craipath[sizeof(tmpl) + 8];
        snprintf(craipath, sizeof(craipath), "%s.crai", tmpl);
        unlink(craipath);
    }
    unlink(tmpl);

    return 0;
}