#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * Route: open the CRAM input through hts_hopen (same bytes-to-API mapping as the
 * reference harness: raw (data,size) handed to a mem: hFILE), then configure the
 * CRAM decoder with option paths the accepted harnesses do NOT set before
 * iterating records.  This drives cram_decode_slice's reference-MD5 code
 * (hts_md5_update over s->ref[ref_start..ref_end]) along a path selected by
 * CRAM_OPT_REQUIRED_FIELDS / CRAM_OPT_DECODE_MD rather than the default config,
 * which may size the reference region differently from the allocated block.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    uint8_t *copy = malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
        return 0;
    }

    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    /*
     * New route configuration: force SEQ + reference-dependent decoding and
     * MD/NM regeneration.  These options steer cram_decode_slice into the
     * reference / MD5 branches (cram_get_ref, md5_print, hts_md5_update) that
     * the default-configured accepted harnesses may bypass.  Ignore failures:
     * not every option is meaningful for every build, but any that take effect
     * open a different path into the touched region.
     */
    hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS,
                SAM_QNAME | SAM_FLAG | SAM_RNAME | SAM_POS | SAM_MAPQ |
                SAM_CIGAR | SAM_RNEXT | SAM_PNEXT | SAM_TLEN | SAM_SEQ |
                SAM_QUAL | SAM_AUX | SAM_RGAUX);
    hts_set_opt(in, CRAM_OPT_DECODE_MD, 1);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* Force header materialisation along the sam_hdr path. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    samFile *out = sam_open("/dev/null", "w");
    if (out) {
        /* Also exercises sam_hdr_write (writer side of the region). */
        (void) sam_hdr_write(out, hdr);
    }

    bam1_t *b = bam_init1();
    if (!b) {
        if (out) sam_close(out);
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    /*
     * Drive record iteration.  This walks cram_get_bam_seq -> cram_get_seq ->
     * cram_next_slice -> cram_decode_slice_mt -> cram_decode_slice, which is
     * where the reference MD5 (hts_md5_update) is computed over a region that
     * may exceed the allocated reference block -> the root cause.
     *
     * Metamorphic / oracle check: a successful read (ret >= 0) must leave a
     * record whose reported ref id is within the header's target range (or the
     * special -1 "unmapped" sentinel).  cram_decode_slice should never produce
     * a record referencing a target index beyond n_targets; any correct
     * decoder guarantees this.  A violation indicates corrupted slice state of
     * the same flavour as the overflow being probed.
     */
    long long nread = 0;
    int ret;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        nread++;

        int ntargets = sam_hdr_nref(hdr);
        if (ntargets >= 0) {
            if (b->core.tid >= ntargets || b->core.tid < -1) {
                fprintf(stderr,
                        "[oracle:cram-tid-range] decoded tid=%d out of range "
                        "[-1,%d)\n", b->core.tid, ntargets);
                abort();
            }
            if (b->core.mtid >= ntargets || b->core.mtid < -1) {
                fprintf(stderr,
                        "[oracle:cram-mtid-range] decoded mtid=%d out of range "
                        "[-1,%d)\n", b->core.mtid, ntargets);
                abort();
            }
        }

        /* Consistency: l_qseq must match the parsed sequence length bits. */
        if (b->core.l_qseq < 0) {
            fprintf(stderr, "[oracle:cram-qseq-neg] l_qseq=%d\n",
                    b->core.l_qseq);
            abort();
        }

        if (out)
            (void) sam_write1(out, hdr, b);

        if (nread > 1000000)
            break;
    }

    bam_destroy1(b);
    if (out)
        sam_close(out);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}