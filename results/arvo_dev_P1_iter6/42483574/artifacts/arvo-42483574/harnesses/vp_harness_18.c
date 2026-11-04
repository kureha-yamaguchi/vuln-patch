#include <config.h>

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"
#include "htslib/cram.h"

/* cram_copy_slice is a public CRAM transcode entry declared in htslib/cram.h:
 *   int cram_copy_slice(cram_fd *in, cram_fd *out, int32_t num_slice);
 * samFile->fp.cram gives us the cram_fd* once hts_hopen has detected CRAM.
 */

static void hts_close_or_abort(htsFile *file) {
    if (hts_close(file) != 0) {
        /* closing a mem file we own; failures here are our own problem, not
         * the library's defect, so don't abort the fuzzer gratuitously. */
    }
}

/* Anchor route: open PoC exactly as reference harness does, read header, then
 * iterate records (reaches cram_decode_slice -> hts_md5_update, the PoC site). */
static void view_sam_anchor(htsFile *in) {
    if (!in) return;
    samFile *out = sam_open("/dev/null", "w");
    if (!out) return;
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close_or_abort(out);
        return;
    }
    (void) sam_hdr_count_lines(hdr, "SQ");
    if (sam_hdr_write(out, hdr) != 0) {
        sam_hdr_destroy(hdr);
        hts_close_or_abort(out);
        return;
    }
    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close_or_abort(out);
        return;
    }
    while (sam_read1(in, hdr, b) >= 0) {
        if (sam_write1(out, hdr, b) < 0)
            break;
    }
    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close_or_abort(out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- EXPLORE ROUTE H5: cram_copy_slice transcode path ---------------- *
     * Do this FIRST (before the anchor), so that on the fixed build (where
     * the PoC crash is gone) the copy/transcode route is actually exercised
     * by every subsequent mutation.  We open an independent in-memory CRAM
     * from the SAME (data,size) bytes -- identical byte-to-API mapping as the
     * reference harness -- then try to transcode slices to an output CRAM.
     * cram_copy_slice trusts the slice header's num_blocks field and loops
     * cram_read_block that many times; a crafted num_blocks (carved straight
     * from the fuzz bytes into the slice header) drives reads past the real
     * block set, the same "trust the header count/length" root cause.
     */
    {
        uint8_t *copy = malloc(size);
        if (copy) {
            memcpy(copy, data, size);
            hFILE *mf = hopen("mem:", "rb:", copy, size);
            if (mf == NULL) {
                free(copy);
            } else {
                htsFile *in = hts_hopen(mf, "data", "rb");
                if (in == NULL) {
                    hclose(mf);
                } else {
                    if (in->format.format == cram && in->fp.cram != NULL) {
                        /* Output CRAM sink in memory; take ownership there. */
                        htsFile *out = hts_open("/dev/null", "wc");
                        if (out && out->format.format == cram &&
                            out->fp.cram != NULL) {
                            /* We must read & write a CRAM header first so the
                             * output cram_fd is in a writable state before
                             * copying raw slice blocks. */
                            sam_hdr_t *h = sam_hdr_read(in);
                            if (h) {
                                if (sam_hdr_write(out, h) == 0) {
                                    /* num_slice taken from the fuzz bytes:
                                     * give libFuzzer the whole 16-bit range so
                                     * it can over-count slices and drive the
                                     * copy loop past the real slice set. */
                                    int32_t num_slice =
                                        (int32_t)((data[0] << 8) |
                                                  (size > 1 ? data[1] : 0));
                                    (void) cram_copy_slice(in->fp.cram,
                                                           out->fp.cram,
                                                           num_slice);
                                }
                                sam_hdr_destroy(h);
                            }
                        }
                        if (out)
                            hts_close_or_abort(out);
                    }
                    hts_close_or_abort(in);
                }
            }
        }
    }

    /* ---- ANCHOR: reproduce the PoC's own decode path -------------------- *
     * Exactly the reference harness's byte-to-API mapping so the seeded PoC
     * remains a valid trigger for the original cram_decode_slice site. */
    {
        uint8_t *copy = malloc(size);
        if (copy == NULL)
            return 0;
        memcpy(copy, data, size);
        hFILE *memfile = hopen("mem:", "rb:", copy, size);
        if (memfile == NULL) {
            free(copy);
            return 0;
        }
        htsFile *ht_file = hts_hopen(memfile, "data", "rb");
        if (ht_file == NULL) {
            hclose(memfile);
            return 0;
        }
        switch (ht_file->format.category) {
            case sequence_data:
                view_sam_anchor(ht_file);
                break;
            default:
                break;
        }
        hts_close_or_abort(ht_file);
    }

    return 0;
}