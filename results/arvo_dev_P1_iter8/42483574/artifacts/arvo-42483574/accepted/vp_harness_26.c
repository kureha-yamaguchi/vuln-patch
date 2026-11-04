#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/* H2: cram_decode_slice external/absent-reference (no_ref==0) MD5 path.
 *
 * Root cause: cram_decode_slice sizes an MD5 digest over
 *   ref_start..ref_end == ref_seq_start .. ref_seq_start+ref_seq_span-1
 * taken straight from the slice header.  In the embedded-ref branch there is
 * a (late, loose) bounds check against b->uncomp_size; in the external /
 * cram_get_ref branch there is none at all -- cram_get_ref may hand back a
 * shorter (or NULL) buffer while hts_md5_update still hashes the declared span.
 *
 * This harness anchors on the recorded PoC's bytes->API mapping (raw CRAM
 * stream handed to hts_hopen, driven through sam_read1), but it opens a NEW
 * route into the region by forcing the decoder down the external-reference
 * branch via hts_set_opt() option paths that no accepted harness exercises
 * (CRAM_OPT_REQUIRED_FIELDS forcing SAM_SEQ, CRAM_OPT_REFERENCE selecting an
 * absent external reference, CRAM_OPT_DECODE_MD).  The container/slice header
 * fields that control the span (ref_base_id<0, ref_seq_id>=0, ref_seq_start,
 * ref_seq_span) are left entirely to the fuzzer's mutation of the seeded PoC,
 * so the fuzzer carries the known dialect into the no_ref branch.
 */

static int initialised = 0;

static void init_once(void) {
    if (!initialised) {
        hts_set_log_level(HTS_LOG_OFF);
        initialised = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    if (size < 6)
        return 0;

    /* Anchor: pass the fuzz bytes to the library exactly as the reference
     * harness does -- no length prefix, no re-encoding.  The seeded PoC is a
     * raw CRAM stream, so this keeps it a valid seed. */
    uint8_t *copy = (uint8_t *)malloc(size);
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

    /* Only interested in CRAM (sequence data). Non-CRAM inputs fall through
     * harmlessly. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    if (in->format.format == cram) {
        /* NEW ROUTE: force the external/absent-reference decode branch.
         *
         * Requiring SAM_SEQ makes cram_decode_slice take the
         *   if (fd->required_fields & SAM_SEQ) cram_get_ref(...)
         * call in the !embed_ref && !no_ref branch -- the H2 site.
         *
         * Setting an (intentionally bogus / absent) external reference path
         * ensures cram_get_ref returns a short or NULL region while the slice
         * header's declared span still governs the MD5 digest size. */
        int required = SAM_SEQ | SAM_QUAL | SAM_AUX | SAM_RNAME | SAM_POS;
        hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, required);

        /* Point the reference at something that cannot satisfy the declared
         * span, so the fetched buffer length diverges from ref_seq_span. */
        hts_set_opt(in, CRAM_OPT_REFERENCE, "/dev/null");

        /* Exercise the MD-decode option path too; this forces the md5/ref
         * machinery that consumes s->ref over the declared span. */
        hts_set_opt(in, CRAM_OPT_DECODE_MD, 1);
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* Force header/hrecs parsing (the decoder needs bfd->hrecs). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    /* Drive the slice decode loop.  Each sam_read1 on a CRAM stream runs
     * cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
     * cram_decode_slice_mt -> cram_decode_slice, taking the external-ref
     * branch we configured above.  The fuzzer-controlled ref_seq_start /
     * ref_seq_span in the slice header are hashed by hts_md5_update. */
    int reads = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        if (++reads > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}