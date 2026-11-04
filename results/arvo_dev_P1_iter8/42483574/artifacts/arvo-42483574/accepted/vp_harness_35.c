#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/* H5 route: drive the recorded CRAM PoC bytes into the slice-decode region
 * through the index-build public entry point (sam_index_build3 / hts_idx),
 * which is NOT exercised by the accepted harness set. This reaches
 * cram_index_build_multiref -> cram_decode_slice along a different caller
 * chain than the sam_read1 route, so cram_decode_estimate_sizes and the
 * ref_seq_span-sized MD5 path are reached via a fresh entry point.
 */

static void init_once(void) {
    static int done = 0;
    if (!done) {
        hts_set_log_level(HTS_LOG_OFF);
        done = 1;
    }
}

/* Open an in-memory htsFile from the fuzz bytes, exactly the reference
 * harness's byte-to-API mapping: raw (data,size), no prefix, no re-encode. */
static htsFile *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return NULL;
    if (size)
        memcpy(copy, data, size);
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return NULL;
    }
    htsFile *fp = hts_hopen(memfile, "data", "rb");
    if (!fp) {
        hclose(memfile);
        return NULL;
    }
    return fp;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    if (size < 4)
        return 0;

    /* ---- NEW ROUTE: index-build entry point over the same CRAM bytes ----
     * sam_index_build3 walks every container/slice to construct an index.
     * For CRAM this drives cram_index_build_multiref -> cram_decode_slice,
     * exercising the ref_seq_start/ref_seq_span / estimate-sizes region
     * from a caller the accepted set never uses. On the fixed build this
     * runs to completion; on the vulnerable build the span-vs-block
     * overflow fires here too if the index path trusts the same fields.
     */
    {
        htsFile *fp_idx = open_mem(data, size);
        if (fp_idx) {
            /* min_shift 0 => CSI/BAI style; sam_index_build3 is a public
             * entry point none of the accepted harnesses call. The out
             * filename is in-memory-safe NULL (build in core, don't write). */
            (void) sam_index_build3(fp_idx, NULL, 0, 1);
            hts_close(fp_idx);
        }
    }

    /* ---- Secondary route: read header + records so the region is also
     * exercised through sam_read1, but AFTER the index route so that on the
     * fixed build the new route is explored first. We keep the exact PoC
     * byte mapping here too. We additionally request only SAM_SEQ fields to
     * steer the external/no_ref ref-fetch branch (H2-adjacent), a different
     * option set than the plain generic read. */
    {
        htsFile *fp = open_mem(data, size);
        if (!fp) {
            return 0;
        }

        if (fp->format.category != sequence_data) {
            hts_close(fp);
            return 0;
        }

        /* Force SEQ (and QUAL) decode so the MD5-over-reference path and the
         * CRAM_RL estimate path are both entered. This is a distinct option
         * configuration from the accepted harnesses. */
        hts_set_opt(fp, CRAM_OPT_REQUIRED_FIELDS,
                    SAM_SEQ | SAM_QUAL | SAM_RNAME | SAM_POS);

        sam_hdr_t *hdr = sam_hdr_read(fp);
        if (!hdr) {
            hts_close(fp);
            return 0;
        }

        bam1_t *b = bam_init1();
        if (!b) {
            sam_hdr_destroy(hdr);
            hts_close(fp);
            return 0;
        }

        int ret;
        long nrec = 0;
        while ((ret = sam_read1(fp, hdr, b)) >= 0) {
            /* Metamorphic / invariant oracle on the decoded reference span:
             * a correct decode must place every record within the header's
             * declared reference length. cram_decode_slice derives ref_end
             * from ref_seq_start+ref_seq_span (the very field whose unchecked
             * use is the root cause); if a record's end position exceeds the
             * target length by more than its own query length, the slice
             * header span was trusted past the reference bounds. This catches
             * a fix that merely clamps the MD5 read but still produces a
             * record spanning outside the reference. */
            if (b->core.tid >= 0 && (b->core.flag & 0x4) == 0) {
                hts_pos_t tlen = sam_hdr_tid2len(hdr, b->core.tid);
                if (tlen > 0) {
                    hts_pos_t endp = bam_endpos(b);
                    hts_pos_t qlen = bam_cigar2qlen(b->core.n_cigar,
                                                    bam_get_cigar(b));
                    /* Allow full read length of slack; a legitimate soft-clip
                     * or overhang never exceeds reference length by more than
                     * the read's own query length. */
                    if (endp > tlen + qlen + 1) {
                        fprintf(stderr,
                                "[oracle:refspan] record end %lld exceeds "
                                "reference len %lld (tid=%d qlen=%lld)\n",
                                (long long)endp, (long long)tlen,
                                b->core.tid, (long long)qlen);
                        abort();
                    }
                }
            }

            if (++nrec > 100000)
                break;
        }

        bam_destroy1(b);
        sam_hdr_destroy(hdr);
        hts_close(fp);
    }

    return 0;
}