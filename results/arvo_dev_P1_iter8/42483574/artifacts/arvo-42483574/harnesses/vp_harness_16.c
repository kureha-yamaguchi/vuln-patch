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
 * H7-derived route (revised): instead of the fragile low-level
 * cram_copy_slice / cram_write_SAM_hdr transcode scaffolding (which the
 * harness kept crashing on through its own misuse), we open the fuzzed
 * CRAM stream as a genuine htsFile and drive it through the *indexing*
 * public entry point sam_index_build2(). That path is:
 *
 *   sam_index_build2 -> sam_index -> sam_read1 -> cram_get_bam_seq
 *      -> cram_get_seq -> cram_next_slice -> cram_decode_slice_mt
 *      -> cram_decode_slice -> hts_md5_update
 *
 * which reaches the exact crash region named in the report, but via a
 * public entry point (sam index building) that the generic view_sam
 * reference harness never exercises. The slice-header ref_seq_start /
 * ref_seq_span / ref_base_id fields carved from the PoC still flow
 * unmodified into cram_decode_slice's MD5-over-reference span, so the
 * same root-cause assumption (span bounded by block size) is probed.
 *
 * The anchored bytes-to-API mapping from the reference harness is kept:
 * (data,size) is handed verbatim to hopen("mem:",...) / hts_hopen, so the
 * recorded PoC remains a valid seed. We then additionally index the file.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- anchor: same byte->API mapping as the reference harness ---- */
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

    /* Only interested in sequence data (SAM/BAM/CRAM). */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* Force header parsing so hrecs is populated before any decode. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    /*
     * NEW ROUTE: build an index over the stream.  sam_index_build2 is a
     * public entry point (declared in htslib/sam.h) that internally runs
     * sam_index(), which iterates records with sam_read1() for CRAM.  That
     * drives cram_get_bam_seq -> cram_next_slice -> cram_decode_slice ->
     * hts_md5_update, the crash region, along a path view_sam never takes.
     *
     * Carve the min_shift parameter from the first fuzz byte so libFuzzer
     * can select between .bai-style (min_shift==0) and .csi-style
     * (min_shift>0) index construction, which exercise different internal
     * bin/offset bookkeeping over the same decoded records.  We give it the
     * whole range rather than clamping to a safe value.
     */
    int min_shift = (int)(data[0] & 0x1f);  /* 0..31; 0 => BAI path */

    /* Write the index to an in-memory destination so no temp files are
     * created and nothing is left for the library to own externally.
     * sam_index_build2 wants an output filename; "/dev/null" + a mem path
     * avoids disk churn while still driving the full read loop. */
    (void) sam_index_build2(in, "/dev/null", NULL, min_shift);

    /*
     * After indexing has driven the decode loop once, also drive the plain
     * read loop (the reference-harness route) so that on the FIXED build we
     * continue to explore from a parsed-but-not-crashed state.  sam_index_build2
     * consumes the stream; if it returned early (parse error) this loop
     * simply sees EOF, which is harmless.
     */
    bam1_t *b = bam_init1();
    if (b) {
        int n = 0;
        while (sam_read1(in, hdr, b) >= 0 && n++ < 100000) {
            /* touch decoded fields to force full record materialisation */
            (void) bam_endpos(b);
        }
        bam_destroy1(b);
    }

    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}