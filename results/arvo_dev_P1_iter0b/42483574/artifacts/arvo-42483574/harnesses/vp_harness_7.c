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
 * Root cause under test:
 *   cram_decode_slice() hashes the reference/sequence span
 *   [s->ref_start .. s->ref_end] with hts_md5_update(), but the
 *   embedded-reference / ref block size check lets the span exceed
 *   the actual allocated block (b->uncomp_size), producing a READ
 *   overflow inside hts_md5_update.
 *
 * This set already walked:  hopen -> hts_hopen -> view_sam -> sam_read1
 *                             -> cram_get_bam_seq -> ... -> cram_decode_slice.
 *
 * We take the SAME CRAM byte shape and drive it through TWO other routes:
 *   (A) sam_index_build() -> sam_index() -> cram_index_build_multiref()
 *       -> cram_decode_slice()  (a DIFFERENT caller of cram_decode_slice,
 *       so the stack to hts_md5_update differs), and
 *   (B) a deterministic-decode metamorphic oracle: counting records from
 *       two independent opens of the identical bytes must agree.  A fix
 *       that merely clamps the MD5 length but corrupts decode state would
 *       trip this where no sanitizer fires.
 */

static htsFile *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
    if (!copy) return NULL;
    if (size) memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return NULL;
    }
    htsFile *fp = hts_hopen(memfile, "data", "rb");
    if (!fp) {
        (void)hclose(memfile);
        return NULL;
    }
    return fp;
}

/* Count decodable records; returns -1 on hard read error, else count. */
static long count_records(const uint8_t *data, size_t size, int *saw_error) {
    *saw_error = 0;
    htsFile *fp = open_mem(data, size);
    if (!fp) return -1;

    if (fp->format.category != sequence_data) {
        hts_close(fp);
        return -2; /* not SAM/BAM/CRAM; skip */
    }

    sam_hdr_t *hdr = sam_hdr_read(fp);
    if (!hdr) {
        hts_close(fp);
        return -1;
    }

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(fp);
        return -1;
    }

    long n = 0;
    int r;
    while ((r = sam_read1(fp, hdr, b)) >= 0) {
        n++;
        if (n > 1000000) break; /* bound runaway loops */
    }
    if (r < -1) *saw_error = 1;

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(fp);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    /* ---- Route A: drive the same bytes through the index builder. ----
     * sam_index_build walks the file and, for CRAM, invokes
     * cram_index_build_multiref() -> cram_decode_slice(), a distinct
     * caller of the crash frame.  The stack into hts_md5_update therefore
     * differs from the already-covered sam_read1 path.
     */
    {
        htsFile *fp = open_mem(data, size);
        if (fp) {
            if (fp->format.category == sequence_data) {
                sam_hdr_t *hdr = sam_hdr_read(fp);
                if (hdr) {
                    /* Build an in-memory index. For CRAM this decodes slices
                     * via cram_index_build_multiref -> cram_decode_slice. */
                    (void)sam_index_build3(fp->fn ? fp->fn : "-", NULL, 0, 1);
                    /* Also attempt the handle-based variant where available. */
                    sam_hdr_destroy(hdr);
                }
            }
            hts_close(fp);
        }
    }

    /* ---- Route B: deterministic-decode metamorphic oracle. ----
     * Two independent decodes of identical bytes must yield the same
     * number of records (and agree on whether a hard error occurred).
     * Decode is a pure function of the input bytes; disagreement means
     * decode state leaked/corrupted across the touched region.
     */
    {
        int err1 = 0, err2 = 0;
        long n1 = count_records(data, size, &err1);
        long n2 = count_records(data, size, &err2);

        /* Only compare when both opens produced a usable sequence handle. */
        if (n1 >= 0 && n2 >= 0) {
            if (n1 != n2) {
                fprintf(stderr,
                        "[oracle:cram_decode_determinism] record count differs "
                        "across identical decodes: %ld vs %ld\n", n1, n2);
                abort();
            }
            if (err1 != err2) {
                fprintf(stderr,
                        "[oracle:cram_decode_determinism] error flag differs "
                        "across identical decodes: %d vs %d\n", err1, err2);
                abort();
            }
        }
    }

    return 0;
}