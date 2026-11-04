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

/*
 * H3 harness: cram_get_ref span-vs-reference-length assumption.
 *
 * Route divergence from accepted harnesses:
 *   - We explicitly request CRAM_OPT_REQUIRED_FIELDS including SAM_SEQ so the
 *     non-embedded (external reference) branch in cram_decode_slice invokes
 *     cram_get_ref(fd, ref_seq_id, ref_seq_start, ref_seq_start+ref_seq_span-1)
 *     with attacker-controlled start/span.  The returned s->ref is then used
 *     for span-length reads (including hts_md5_update), under the assumption
 *     that the span matches the available reference length.
 *   - We reach sam_read1 through sam_index_build (public entry -> sam_index ->
 *     sam_read1), a route no accepted harness takes, as well as the normal
 *     read loop, to open two distinct call paths into the crash region.
 *
 * We do NOT clamp or re-encode the file-supplied fields; libFuzzer mutates the
 * raw CRAM bytes (the recorded PoC remains a valid seed because the main input
 * is passed to hopen/hts_hopen exactly as the reference harness does).
 */

static void hts_close_quiet(htsFile *fp) {
    if (fp) hts_close(fp);
}

/* Drive the external-reference decode path through the normal read loop. */
static void drive_read_loop(htsFile *in) {
    if (!in)
        return;

    /* Force SAM_SEQ (and more) into required_fields so cram_decode_slice
       takes the !embed_ref, !no_ref branch and calls cram_get_ref. */
    int req = SAM_SEQ | SAM_QNAME | SAM_FLAG | SAM_RNAME | SAM_POS |
              SAM_MAPQ | SAM_CIGAR | SAM_RNEXT | SAM_PNEXT | SAM_TLEN |
              SAM_QUAL | SAM_AUX | SAM_RGAUX;
    hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, req);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr)
        return;

    /* Force header parse into hrecs (needed by cram_decode_slice's bfd). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        return;
    }

    long guard = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        /* Decoding each record walks cram_get_seq -> cram_next_slice ->
           cram_decode_slice -> cram_get_ref -> hts_md5_update. */
        if (++guard > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

/* NEW ROUTE: build an index.  sam_index_build -> sam_index -> sam_read1 ->
   cram_get_bam_seq -> ... -> cram_decode_slice -> cram_get_ref.  This reaches
   the same crash region through a public entry point no accepted harness uses. */
static void drive_index_build(const uint8_t *data, size_t size) {
    hFILE *memfile;
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return;
    if (size)
        memcpy(copy, data, size);

    memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);
        return;
    }

    if (in->format.category != sequence_data) {
        hts_close_quiet(in);
        return;
    }

    /* Same required-fields coercion so the index builder's internal
       sam_read1 loop exercises the external-reference decode path. */
    int req = SAM_SEQ | SAM_RNAME | SAM_POS | SAM_CIGAR | SAM_AUX;
    hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, req);

    /* sam_index_build is a public API that internally calls sam_index(),
       which loops over sam_read1() to construct the index -- driving the
       exact decode region but via a distinct caller. */
    (void) sam_index_build3(in, "/dev/null", NULL, 0);

    hts_close_quiet(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* -------- Anchor: same bytes-to-API mapping as the reference harness. --
       Pass (data,size) straight to hopen/hts_hopen; this keeps the recorded
       CRAM PoC a valid seed.  We then drive the read loop with SAM_SEQ forced
       on, taking the external-reference cram_get_ref branch (H3). */
    {
        uint8_t *copy = malloc(size);
        if (!copy)
            return 0;
        memcpy(copy, data, size);

        hFILE *memfile = hopen("mem:", "rb:", copy, size);
        if (!memfile) {
            free(copy);
        } else {
            htsFile *in = hts_hopen(memfile, "data", "rb");
            if (!in) {
                hclose(memfile);
            } else {
                if (in->format.category == sequence_data)
                    drive_read_loop(in);
                else if (in->format.category == variant_data)
                    ; /* not our region */
                hts_close_quiet(in);
            }
        }
    }

    /* -------- New route: re-open the same bytes and drive the index-build
       path (sam_index_build3 -> sam_index -> sam_read1 -> decode region).
       On the fixed build (where the known crash is gone) this explores a
       second, independently-reachable entry into cram_get_ref. */
    drive_index_build(data, size);

    return 0;
}