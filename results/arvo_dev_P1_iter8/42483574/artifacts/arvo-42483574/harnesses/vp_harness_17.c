#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/* New route into the CRAM slice-decode region:
 *   - anchor: open the fuzzed bytes as a CRAM/SAM/BAM file via hts_hopen and
 *     drive sam_read1() (reaches cram_get_bam_seq -> cram_decode_slice ->
 *     hts_md5_update, the recorded crash chain).
 *   - new entry point not exercised by earlier harnesses: build an index over
 *     the same opened file with sam_index_build3(), whose internal sam_index()
 *     path calls sam_read1() over every slice through a DIFFERENT caller chain
 *     (sam_index -> sam_read1), exercising the same unchecked ref_seq_span MD5
 *     logic along a route the fix may not have hardened.
 *
 * Everything is done through public API only; no low-level cram_* writer or
 * cram_copy_slice misuse, no NULL filenames.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* ---- Route A: direct decode via sam_read1 over an in-memory file ---- */
    {
        uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
        if (!copy)
            return 0;
        memcpy(copy, data, size);

        /* hopen does not take ownership of copy; hts_hopen does on success. */
        hFILE *memfile = hopen("mem:", "rb:", copy, size);
        if (!memfile) {
            free(copy);
            return 0;
        }

        htsFile *in = hts_hopen(memfile, "data", "rb");
        if (!in) {
            /* hts_hopen failed: it did not take ownership, close memfile. */
            hclose(memfile);
            free(copy);
            return 0;
        }

        /* Only drive sequence data through the CRAM/SAM decode path. */
        if (in->format.category == sequence_data) {
            sam_hdr_t *hdr = sam_hdr_read(in);
            if (hdr) {
                /* Force header parsing (populates hrecs, as reference does). */
                (void) sam_hdr_count_lines(hdr, "SQ");

                bam1_t *b = bam_init1();
                if (b) {
                    int ret;
                    long guard = 0;
                    /* Decode records: this pushes the fuzzed slice through
                     * cram_decode_slice and the ref_seq_span MD5 path. */
                    while ((ret = sam_read1(in, hdr, b)) >= 0) {
                        if (++guard > 100000)
                            break;
                    }
                    bam_destroy1(b);
                }
                sam_hdr_destroy(hdr);
            }
        }

        hts_close(in);   /* also frees the memfile/copy it owns */
    }

    /* ---- Route B (NEW): index-build entry point over the same bytes ----
     * sam_index_build3() internally calls sam_index() -> sam_read1(), a
     * distinct caller of the faulting region. We must give it a real,
     * seekable file, so write the fuzzed bytes to a mem: file and reopen.
     * All arguments are valid, non-NULL filenames to avoid harness misuse.
     */
    {
        /* Materialise the fuzzed bytes into a seekable in-memory file that
         * carries a real "filename" hts_open can resolve and that supports
         * seeking (indexing needs seeks). We use a backing mem: hFILE and
         * reopen it read-only through hts_hopen so hts_open-style indexing
         * operates on an owned, seekable stream. */
        uint8_t *copy2 = (uint8_t *)malloc(size ? size : 1);
        if (!copy2)
            return 0;
        memcpy(copy2, data, size);

        hFILE *memfile2 = hopen("mem:", "rb:", copy2, size);
        if (!memfile2) {
            free(copy2);
            return 0;
        }

        htsFile *in2 = hts_hopen(memfile2, "cram_index_probe", "rb");
        if (!in2) {
            hclose(memfile2);
            free(copy2);
            return 0;
        }

        if (in2->format.category == sequence_data) {
            /* Read the header first (sam_index requires a valid header, and
             * populates hrecs as the real tooling does). */
            sam_hdr_t *hdr2 = sam_hdr_read(in2);
            if (hdr2) {
                (void) sam_hdr_count_lines(hdr2, "SQ");

                /* Carve a min_shift landmark from the fuzz bytes: 0 selects a
                 * BAI/CSI-style index, >0 selects CSI; let the fuzzer explore
                 * both. This is the in-file-driven field for this route. */
                int min_shift = (int)(data[0] & 0x1f); /* 0..31 */

                /* Drive the index path. sam_index_build3 walks the records via
                 * sam_index -> sam_read1, exercising the same slice decode and
                 * ref_seq_span MD5 logic through a different caller. Index is
                 * written to a throwaway path; return value ignored. */
                (void) sam_index_build3(in2, "/dev/null", min_shift, 0);

                sam_hdr_destroy(hdr2);
            }
        }

        hts_close(in2);
    }

    return 0;
}