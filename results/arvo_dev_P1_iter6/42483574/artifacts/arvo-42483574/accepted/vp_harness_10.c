#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"

/* CRAM magic + version as seen in the PoC first bytes:
   43 52 41 4d 02 00 -> "CRAM", major 2, minor 0 */
static const uint8_t CRAM_HDR[6] = { 0x43, 0x52, 0x41, 0x4d, 0x02, 0x00 };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need at least some body to splice behind the fixed CRAM header. */
    if (size < 8)
        return 0;

    /* Build the variant container in-harness: emit the fixed CRAM magic +
     * version so the library commits to the CRAM dialect immediately, then
     * splice the fuzz bytes as the container/slice-header body. The fuzzer
     * controls container ref_seq_id / ref_seq_start / ref_seq_span and slice
     * header fields, driving cram_next_slice's range-filter arithmetic and the
     * span-derived reference read in cram_decode_slice. We do NOT clamp any of
     * those fields. */
    size_t total = sizeof(CRAM_HDR) + size;
    uint8_t *buf = malloc(total);
    if (!buf)
        return 0;
    memcpy(buf, CRAM_HDR, sizeof(CRAM_HDR));
    memcpy(buf + sizeof(CRAM_HDR), data, size);

    /* hopen does not take ownership; hts_hopen does. */
    hFILE *memfile = hopen("mem:", "rb:", buf, total);
    if (!memfile) {
        free(buf);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        /* hts_hopen failed: we still own memfile. */
        if (hclose(memfile) != 0) {
            /* cannot do much; let it go */
        }
        free(buf);
        return 0;
    }

    /* Only pursue the CRAM/SAM sequence path. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        free(buf);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        free(buf);
        return 0;
    }

    /* NEW ROUTE: instead of the generic unlimited sam_read1 loop that leaves
     * fd->range.refid == -2 (range filtering disabled in cram_next_slice),
     * establish an index-driven iterator with a concrete refid/range. This
     * forces fd->range to a real refid so cram_next_slice exercises the
     * container ref_seq_start + ref_seq_span-1 range-inclusion arithmetic that
     * gates the vulnerable cram_decode_slice span read -- a path the accepted
     * harnesses' plain sam_read1 loop skips. We still reach the same region
     * (cram_next_slice -> cram_decode_slice_mt -> cram_decode_slice ->
     * hts_md5_update) but via the range-filtered entry. */

    int nref = sam_hdr_nref(hdr);

    /* Attempt an in-memory index load (sam_index_load may fail for a bare
     * stream; that is fine -- we fall through to a direct read loop that still
     * drives cram_next_slice). */
    hts_idx_t *idx = sam_index_load2(in, "data", NULL);

    if (idx) {
        /* Query a few reference ids / ranges carved from the fuzz bytes so the
         * range filter in cram_next_slice sees non-default refid/start/end. */
        int tid_sel = (nref > 0) ? ((int)data[0] % (nref + 1) - 1) : (int)((int8_t)data[0]);
        hts_pos_t beg = (hts_pos_t)(((uint32_t)data[1] << 8) | data[2]);
        hts_pos_t end = (hts_pos_t)(((uint32_t)data[3] << 16) |
                                    ((uint32_t)data[4] << 8) | data[5]);
        if (end < beg) end = beg;

        hts_itr_t *iter = sam_itr_queryi(idx, tid_sel, beg, end);
        if (iter) {
            bam1_t *b = bam_init1();
            if (b) {
                int n = 0;
                while (n < 4096 && sam_itr_next(in, iter, b) >= 0)
                    n++;
                bam_destroy1(b);
            }
            hts_itr_destroy(iter);
        }
        hts_idx_destroy(idx);
    } else {
        /* No usable index: fall back to a bounded direct read loop. This still
         * reaches cram_get_seq -> cram_next_slice -> cram_decode_slice, but the
         * primary new-route work above is what distinguishes this harness. */
        bam1_t *b = bam_init1();
        if (b) {
            int n = 0;
            while (n < 4096 && sam_read1(in, hdr, b) >= 0)
                n++;
            bam_destroy1(b);
        }
    }

    sam_hdr_destroy(hdr);
    hts_close(in);
    free(buf);
    return 0;
}