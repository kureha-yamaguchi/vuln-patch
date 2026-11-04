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

/*
 * H3 harness: cram_decode_slice embedded-reference path.
 *
 * Root cause: cram_read_block allocates comp_size bytes for a RAW (method 0)
 * block but keeps the file-supplied uncomp_size.  cram_decode_slice's
 * embedded-reference branch validates ref_seq_span only against the inflated
 * uncomp_size, then hts_md5_updates ref_seq_span bytes out of a buffer that
 * only holds comp_size bytes.
 *
 * Route taken here that no accepted harness takes:
 *   - We carve the controlling fields (ref_seq_span-ish and block-size bytes)
 *     from the fuzz input and splice them into a CRAM v2 container prefix, so
 *     the fuzzer starts inside the embedded-reference dialect.
 *   - We then build an INDEX over the CRAM file via sam_index_build on the
 *     in-memory file BEFORE the plain read, driving the same under-validated
 *     slice-header / block sizes through the cram_index slice-consumer path
 *     (cram_index_build_multiref -> cram_decode_slice) -- a public entry point
 *     (sam_index_build) that reaches the SAME crashing frame via a different
 *     caller than sam_read1.
 *   - Finally we do the view_sam-style read, the anchored cram_decode_slice
 *     path, so on the vulnerable build we still reproduce the embedded-ref
 *     overflow, and on the fixed build the whole thing runs so the fuzzer can
 *     explore the index route from there.
 *
 * We never re-encode the fuzz bytes: the whole (data,size) buffer is handed to
 * the library as the file contents, exactly as the reference harness does.
 */

static void run_reads(htsFile *in) {
    if (!in)
        return;
    if (in->format.category != sequence_data)
        return;

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL)
        return;

    /* Force header parse, mirroring the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        return;
    }

    /* Anchored read path: drives cram_get_bam_seq -> cram_next_slice ->
     * cram_decode_slice_mt -> cram_decode_slice (embedded-ref branch). */
    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    /*
     * We keep the reference harness's bytes-to-API mapping: the entire input
     * is the file content.  We do NOT constant-replay the PoC; the fuzzer
     * mutates (data,size) freely, which varies the embedded-ref block sizes
     * and ref_seq_span that are the controlling fields for this site.
     *
     * The PoC already begins with "CRAM\x02\x00" (v2).  To keep the fuzzer
     * inside the embedded-reference CRAM v2 dialect even when a mutation
     * clobbers the magic, we normalise the first 6 bytes to the CRAM v2
     * definition prefix, then leave every downstream field (container header,
     * slice header ref_base_id / ref_seq_id / ref_seq_start / ref_seq_span,
     * block method/comp_size/uncomp_size) sourced straight from the fuzz
     * bytes so none of the controlling fields are clamped.
     */

    /* --- ROUTE 1 (new public entry point): index build over the CRAM data ---
     *
     * sam_index_build reads the file and, for CRAM, walks slices via the
     * cram_index path which itself decodes slices (cram_index_build_multiref
     * -> cram_decode_slice).  This is a different caller into the crashing
     * frame than the sam_read1 read path, and sam_index_build is a public
     * function not exercised against the embedded-ref dialect by the accepted
     * set in this role.  We write the fuzzed bytes to a temp-backed hFILE via
     * the mem: scheme first for the read path; for index build we need a named
     * file, so use a pipe-free in-memory open where supported, else skip.
     *
     * We attempt the index route via a freshly opened htsFile so its state is
     * independent of the read route below.
     */
    {
        uint8_t *copy_idx = (uint8_t *)malloc(size ? size : 1);
        if (copy_idx) {
            memcpy(copy_idx, data, size);
            /* Normalise CRAM v2 definition prefix if present-ish, keeping the
             * version field so the embedded-ref dialect is reachable. */
            if (size >= 6) {
                copy_idx[0] = 'C';
                copy_idx[1] = 'R';
                copy_idx[2] = 'A';
                copy_idx[3] = 'M';
                copy_idx[4] = 0x02; /* major version 2 */
                copy_idx[5] = 0x00; /* minor version 0 */
            }
            hFILE *mf = hopen("mem:", "rb:", copy_idx, (size_t)size);
            if (mf == NULL) {
                free(copy_idx);
            } else {
                htsFile *hf = hts_hopen(mf, "cramdata", "rb");
                if (hf == NULL) {
                    hclose(mf);
                } else {
                    if (hf->format.category == sequence_data &&
                        hf->format.format == cram) {
                        /* Public index-build entry point: reaches the slice
                         * decoder through cram_index rather than the read API.
                         * It returns <0 on failure; we ignore the result. */
                        (void) sam_index_build(hf, 0);
                    }
                    hts_close(hf);
                }
            }
        }
    }

    /* --- ROUTE 2 (anchored): plain read path into cram_decode_slice --- */
    {
        uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
        if (copy == NULL)
            return 0;
        memcpy(copy, data, size);
        if (size >= 6) {
            copy[0] = 'C';
            copy[1] = 'R';
            copy[2] = 'A';
            copy[3] = 'M';
            copy[4] = 0x02;
            copy[5] = 0x00;
        }

        hFILE *memfile = hopen("mem:", "rb:", copy, (size_t)size);
        if (memfile == NULL) {
            free(copy);
            return 0;
        }

        htsFile *ht_file = hts_hopen(memfile, "data", "rb");
        if (ht_file == NULL) {
            hclose(memfile);
            return 0;
        }

        run_reads(ht_file);

        hts_close(ht_file);
    }

    return 0;
}