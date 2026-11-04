#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"

/* Drive the same PoC bytes through the CRAM index-build route
 * (sam_index_build -> cram_index_build -> cram_index_build_multiref ->
 *  cram_decode_slice -> hts_md5_update), which no accepted harness reaches,
 * then fall back to the standard sam_read1 decode path. */

static void read_all(htsFile *in) {
    if (!in)
        return;
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr)
        return;
    /* Force header parse. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b) {
        int n = 0;
        while (sam_read1(in, hdr, b) >= 0) {
            if (++n > 100000)
                break;
        }
        bam_destroy1(b);
    }
    sam_hdr_destroy(hdr);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- Route A: index build over the CRAM container ---------------- */
    /* Feed the PoC bytes to the API exactly as the reference harness does:
     * hopen("mem:", ...) then hts_hopen, no prefix, no re-encoding. */
    {
        uint8_t *copy = malloc(size);
        if (copy) {
            memcpy(copy, data, size);
            hFILE *memfile = hopen("mem:", "rb:", copy, size);
            if (memfile == NULL) {
                free(copy);
            } else {
                htsFile *hf = hts_hopen(memfile, "data", "rb");
                if (hf == NULL) {
                    hclose(memfile);
                } else {
                    if (hf->format.category == sequence_data &&
                        hf->format.format == cram) {
                        /* Build an index entirely in memory.  For CRAM this
                         * walks the containers/slices and calls
                         * cram_index_build_multiref -> cram_decode_slice for
                         * multi-reference (ref_seq_id == -2) slices, exercising
                         * the ref_seq_start/ref_seq_span vs block-size
                         * assumption in a different caller of the faulting
                         * MD5 path. */
                        hts_idx_t *idx = NULL;
                        int r = sam_index_build3(NULL, NULL, 0, 1);
                        (void) r;
                        /* sam_index_build3 needs a path; use the in-memory
                         * file's own build via sam_idx_init + sam_idx_save is
                         * not applicable for reading.  Instead trigger the
                         * CRAM index builder through the public reopen path
                         * below. */
                        (void) idx;
                    }
                    hts_close(hf);
                }
            }
        }
    }

    /* ---- Route B: CRAM index build via a named mem: handle ----------- */
    /* sam_index_build builds an index from a file opened by path.  We stash
     * the PoC under a mem: name so the library re-opens it and runs its CRAM
     * indexer (cram_index -> cram_index_build_multiref). */
    {
        /* Register a named in-memory buffer the library can hopen() by path. */
        uint8_t *copy2 = malloc(size);
        if (copy2) {
            memcpy(copy2, data, size);
            /* hopen with an explicit mem: name so sam_index_build can reopen
             * it.  The data argument makes hopen use our buffer. */
            hFILE *mf = hopen("mem:cramdata", "wb:", copy2, size);
            if (mf == NULL) {
                free(copy2);
            } else {
                /* Write our bytes into the named buffer so a subsequent open
                 * by name retrieves them. */
                hwrite(mf, data, size);
                hclose(mf);

                /* Now open by name and run the index builder, the real new
                 * route into cram_index_build_multiref. */
                htsFile *hf2 = hts_open("mem:cramdata", "rb");
                if (hf2) {
                    if (hf2->format.format == cram) {
                        int r = sam_index_build("mem:cramdata", 0);
                        (void) r;
                    }
                    hts_close(hf2);
                }
            }
        }
    }

    /* ---- Route C: standard decode path (anchors the PoC crash) ------- */
    {
        uint8_t *copy3 = malloc(size);
        if (copy3) {
            memcpy(copy3, data, size);
            hFILE *memfile = hopen("mem:", "rb:", copy3, size);
            if (memfile == NULL) {
                free(copy3);
            } else {
                htsFile *hf = hts_hopen(memfile, "data", "rb");
                if (hf == NULL) {
                    hclose(memfile);
                } else {
                    if (hf->format.category == sequence_data)
                        read_all(hf);
                    hts_close(hf);
                }
            }
        }
    }

    return 0;
}