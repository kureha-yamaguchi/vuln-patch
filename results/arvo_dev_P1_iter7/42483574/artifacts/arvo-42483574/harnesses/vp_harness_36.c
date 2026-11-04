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
 * H5-adjacent route: instead of the ordinary CRAM read path
 * (view_sam -> sam_read1 -> cram_get_bam_seq -> cram_next_slice
 *  -> cram_decode_slice), drive the SAME CRAM bytes through the
 * index-build path:
 *
 *   sam_index_build -> sam_index -> (CRAM) cram_index_build
 *     -> cram_index_build_multiref -> cram_decode_slice -> hts_md5_update
 *
 * cram_index_build_multiref is a region function NOT yet exercised by
 * any accepted harness, and sam_index_build drives it via a public API.
 * It trusts the same untrusted slice-header / block-size fields
 * (ref_seq_id/start/span, uncomp_size) that the original over-read
 * relies on, so a RAW block with uncomp_size > comp_size reached here
 * hits the same assumption through a different caller.
 *
 * The CRAM indexer needs a real file on disk (it re-opens by filename
 * and seeks), so we materialise the fuzz bytes to a temp file and keep
 * the reference harness's byte-to-API mapping: the raw (data,size) IS
 * the CRAM container stream, byte for byte, no re-encoding.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* Write the fuzz bytes verbatim to a temp CRAM file. */
    char path[] = "/tmp/hts_fuzz_idx_XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0)
        return 0;

    size_t off = 0;
    while (off < size) {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0) {
            close(fd);
            unlink(path);
            return 0;
        }
        off += (size_t)w;
    }
    close(fd);

    /* Open it as an HTS file; only proceed for CRAM/sequence data. */
    htsFile *in = hts_open(path, "rb");
    if (!in) {
        unlink(path);
        return 0;
    }

    if (in->format.category != sequence_data) {
        hts_close(in);
        unlink(path);
        return 0;
    }

    /*
     * Reading the header forces CRAM file-definition / container
     * parsing much like the reference harness, and is required before
     * the indexer can walk slices.
     */
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        unlink(path);
        return 0;
    }

    /*
     * Build the index. For CRAM this routes into the cram indexer and,
     * for multiref slices (ref_seq_id == -2), into
     * cram_index_build_multiref -> cram_decode_slice, driving the same
     * untrusted uncomp_size / ref_seq_span data flow that underlies the
     * original md5 over-read, but via a different public entry point
     * (sam_index_build) and a different internal caller than the read
     * path the accepted harnesses already cover.
     *
     * min_shift 0 selects the native (.crai for CRAM) index format.
     */
    (void) sam_index_build(path, 0);

    /*
     * Also exercise the ordinary read path afterwards on the same
     * parsed file, so that on the FIXED build (where the indexer no
     * longer over-reads) the fuzzer still gets coverage of the decode
     * region from both routes.
     */
    bam1_t *b = bam_init1();
    if (b) {
        int n = 0;
        while (n++ < 1000 && sam_read1(in, hdr, b) >= 0)
            ;
        bam_destroy1(b);
    }

    sam_hdr_destroy(hdr);
    hts_close(in);

    /* Clean up temp files (ignore errors). */
    unlink(path);
    {
        /* Remove any index artifact the builder may have created. */
        char idx1[sizeof(path) + 8];
        snprintf(idx1, sizeof(idx1), "%s.crai", path);
        unlink(idx1);
        char idx2[sizeof(path) + 8];
        snprintf(idx2, sizeof(idx2), "%s.csi", path);
        unlink(idx2);
        char idx3[sizeof(path) + 8];
        snprintf(idx3, sizeof(idx3), "%s.bai", path);
        unlink(idx3);
    }

    return 0;
}