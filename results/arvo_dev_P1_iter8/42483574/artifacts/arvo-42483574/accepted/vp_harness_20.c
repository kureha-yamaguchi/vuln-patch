#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H7 route: drive the PoC-derived CRAM stream through the normal public
 * decode path (sam_hdr_read + sam_read1), but FORCE the reference / MD5
 * verification machinery to run by requiring SAM_SEQ (and all the other
 * fields the CRAM decoder needs to reconstruct the sequence and compute
 * the per-slice MD5 over ref_seq_start..ref_seq_span).
 *
 * The reference harness drives the generic view path.  We diverge by:
 *   - using hts_set_opt(CRAM_OPT_REQUIRED_FIELDS, SAM_SEQ|...) so the
 *     embedded/external reference branch in cram_decode_slice runs and
 *     the hts_md5_update over the declared span is exercised, which is
 *     precisely the under-fuzzed root-cause region.
 *   - optionally re-driving the same bytes a second time with a different
 *     required-fields mask so the fuzzer explores both the SEQ-required
 *     and SEQ-absent code paths around the same unchecked ref span.
 *
 * Ownership notes (fixing earlier harness mistakes):
 *   - hopen("mem:", ..., copy, size) takes ownership of `copy`; we must
 *     NOT free it ourselves, and hts_close/hclose handle teardown.
 *   - we never call low-level CRAM writer internals (no cram_copy_slice,
 *     no cram_write_SAM_hdr) — those require fully-populated internal
 *     state the harness cannot legitimately build, and crashed on setup.
 *   - we never pass NULL filenames to hts_open / index builders.
 */

static void run_once(const uint8_t *data, size_t size, int required_fields) {
    uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
    if (!copy)
        return;
    if (size)
        memcpy(copy, data, size);

    /* hopen takes ownership of `copy` on success. */
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        /* hts_hopen failed: it did not take over memfile, so close it
         * (which also frees the buffer it owns). */
        hclose(memfile);
        return;
    }

    /* Only interested in CRAM/BAM/SAM sequence data. */
    if (in->format.category != sequence_data) {
        hts_close(in);
        return;
    }

    /* Force the sequence-reconstruction + MD5 verification machinery to
     * run.  This drives cram_decode_slice into the embedded/external
     * reference branch where ref_seq_span sizes the hashed region. */
    (void) hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, required_fields);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return;
    }

    /* Force header parsing (populates hrecs, etc). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return;
    }

    /* Drive the decoder through every record: this walks cram_next_slice
     * -> cram_decode_slice_mt -> cram_decode_slice -> hts_md5_update. */
    long guard = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        /* Touch the decoded record a little so the optimiser can't elide
         * the decode work. */
        (void) b->core.pos;
        if (++guard > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    /* Carve one control byte to let the fuzzer flip the required-fields
     * mask, which selects between the SEQ-required (reference fetch +
     * MD5) branch and the leaner decode path around the same unchecked
     * ref_seq_span.  We hand libFuzzer the whole range; do not clamp to
     * "safe" values. */
    uint8_t ctl = data[0];

    /* Route 1 (primary anchor): require SEQ + QUAL + related fields so the
     * reference/MD5 path is exercised.  This reproduces the dialect the
     * PoC was shaped for while driving it through the required-fields
     * option the reference harness never sets. */
    int rf1 = SAM_QNAME | SAM_FLAG | SAM_RNAME | SAM_POS | SAM_CIGAR |
              SAM_SEQ | SAM_QUAL | SAM_AUX | SAM_RGAUX;

    run_once(data, size, rf1);

    /* Route 2: a different required-fields mask derived from the fuzz
     * byte, so mutations explore the sibling branch (different fields,
     * possibly SEQ absent) through the same slice decode. */
    if (ctl & 0x01) {
        int rf2 = (ctl & 0x02) ? (SAM_FLAG | SAM_POS)
                               : (SAM_SEQ | SAM_RNAME | SAM_POS);
        run_once(data, size, rf2);
    }

    return 0;
}