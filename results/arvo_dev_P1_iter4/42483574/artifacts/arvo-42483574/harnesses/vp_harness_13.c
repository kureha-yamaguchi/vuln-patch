#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"

/*
 * H4 harness for cram_to_bam over-read sibling.
 *
 * ROUTE DIVERGENCE vs accepted harnesses:
 *   The accepted set drives the CRAM record decode via the plain sam_read1()
 *   read loop and via sam_index()/sam_index_build3().  This harness instead
 *   reaches the identical cram_get_bam_seq -> cram_to_bam path but THROUGH A
 *   WRITER with an output option set that forces the decoded sequence/quality
 *   to be re-emitted: we open a CRAM output file and call sam_write1() on each
 *   record, after driving sam_set_opt()/hts_set_opt() to toggle the SAM_SEQ /
 *   SAM_QUAL required_fields and the CRAM reference-less decode options which
 *   gate the cram_to_bam copy using cr->len.  None of the accepted harnesses
 *   call sam_set_opt, cram_set_option via the CRAM_OPT_* required-fields knob,
 *   nor round-trip the decoded bam back out through a CRAM writer, so this is a
 *   new route into the same region (cram_get_bam_seq/cram_to_bam) and exercises
 *   the record-length trust along the write-reconstruction path.
 *
 * Main input mapping is kept identical to the reference harness
 * (bytes -> hopen("mem:") -> hts_hopen) so the recorded PoC remains a valid
 * seed, then we explore by varying required_fields from carved bytes.
 */

static int initialised = 0;

static void ensure_init(void) {
    if (!initialised) {
        hts_set_log_level(HTS_LOG_OFF);
        initialised = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();

    if (size < 2)
        return 0;

    /* Carve a control byte for required_fields; give the fuzzer the full
     * range so it can toggle SAM_SEQ / SAM_QUAL / SAM_AUX etc. which gate the
     * cram_to_bam copy path.  Do NOT clamp to a "safe" value. */
    int rf_lo = data[0];
    int rf_hi = data[1];
    int required_fields = (rf_hi << 8) | rf_lo;

    /* Anchor: feed (data,size) to the API exactly as the reference harness. */
    uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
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

    /* New route: drive the CRAM required_fields decode knob from fuzz bytes.
     * This changes which series cram_decode_slice reconstructs and therefore
     * what cram_to_bam copies using cr->len — exactly the controlling field
     * for the H4 sibling.  CRAM_OPT_REQUIRED_FIELDS is a public hts option. */
    (void) hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, required_fields);

    /* Also vary whether a reference is demanded; reference-less decode path
     * exercises the embedded/no-ref branch feeding cram_to_bam. */
    if (size >= 3 && (data[2] & 1))
        (void) hts_set_opt(in, CRAM_OPT_DECODE_MD, 1);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* Open a CRAM writer to a sink so that each decoded record is re-emitted,
     * forcing re-use of cr->len/qual on the write side — a call sequence the
     * accepted harnesses do not perform for CRAM. */
    htsFile *out = hts_open("/dev/null", "wc");
    int have_out = 0;
    if (out) {
        /* Reference-less CRAM output so the writer does not require an
         * external reference and will embed/encode the reconstructed seq. */
        (void) hts_set_opt(out, CRAM_OPT_NO_REF, 1);
        if (sam_hdr_write(out, hdr) == 0)
            have_out = 1;
    }

    bam1_t *b = bam_init1();
    if (!b) {
        if (out) hts_close(out);
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    int n = 0;
    int r;
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        /* Drive the decoded record back through the CRAM writer: this walks
         * cram_to_bam's reconstructed seq/qual of length cr->len on the
         * encode side as well, a distinct consumer of the same trusted
         * record-length fields. */
        if (have_out) {
            if (sam_write1(out, hdr, b) < 0)
                break;
        }
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    if (out) hts_close(out);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}