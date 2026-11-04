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

/* H2: cram_decode_slice embedded-reference branch.
 *
 * Root cause: in the embed_ref=1 path, cram_decode_slice sets
 *   s->ref = BLOCK_DATA(b); s->ref_end = ref_seq_start + ref_seq_span - 1;
 * BEFORE the "embedded reference too small" check, and that check compares
 *   (s->ref_end - s->ref_start) > b->uncomp_size
 * which is off-by-one w.r.t. the actual md5_update length (ref_end-ref_start+1
 * style spans vs uncomp_size). A crafted ref_seq_span slightly larger than the
 * embedded block's uncomp_size overruns the block when md5_update reads it.
 *
 * Route novelty vs the accepted set:
 *  - drive the parsed CRAM through hts_set_opt(CRAM_OPT_REQUIRED_FIELDS, SAM_SEQ)
 *    BEFORE iterating, forcing the reference/MD5 path to be taken (otherwise the
 *    seq-less fast path can skip the md5_update read entirely);
 *  - also call cram_get_ref() directly with carved boundary span values, a
 *    distinct exploration of the span-vs-allocation assumption on the
 *    non-embedded side of the same branch.
 *
 * Anchor: keep the reference harness's bytes-to-API mapping (hopen "mem:" +
 * hts_hopen) so the recorded CRAM PoC remains a valid seed; the fuzzer owns the
 * slice-header span / embedded-block-size bytes through mutation.
 */

static void hts_close_or_quiet(htsFile *file) {
    if (file) hts_close(file);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    /* Copy; hopen("mem:") does not take ownership (reference harness note). */
    uint8_t *copy = (uint8_t *)malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (!ht_file) {
        if (hclose(memfile) != 0) {
            /* let the container owner handle it */
        }
        return 0;
    }

    /* Only pursue sequence data (CRAM lands here). */
    if (ht_file->format.category != sequence_data) {
        hts_close_or_quiet(ht_file);
        return 0;
    }

    /*
     * NEW ROUTE: force the sequence/reference path to be live so the embedded
     * reference md5_update at cram_decode_slice is actually reached. Without
     * SAM_SEQ required, the no-ref / seq-less shortcut can bypass the overrun.
     *
     * CRAM_OPT_REQUIRED_FIELDS takes an int of SAM_* flags. We OR in SAM_SEQ
     * plus SAM_QUAL unconditionally so mutations do not disable this route, but
     * let a carved byte optionally add the full field set to vary decode depth.
     */
    int req = SAM_SEQ | SAM_QUAL;
    if (data[0] & 0x01) req |= SAM_AUX;
    if (data[0] & 0x02) req |= SAM_RGAUX;
    (void) hts_set_opt(ht_file, CRAM_OPT_REQUIRED_FIELDS, req);

    /* Keep decode single-threaded so cram_decode_slice runs inline in this
     * thread (cram_decode_slice_mt -> cram_decode_slice without pool), making
     * the embedded-reference overrun observable on the main stack. */
    (void) hts_set_opt(ht_file, CRAM_OPT_NTHREADS, 0);

    sam_hdr_t *hdr = sam_hdr_read(ht_file);
    if (!hdr) {
        hts_close_or_quiet(ht_file);
        return 0;
    }

    /* Force header parse (mirrors reference harness). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    /*
     * EXPLORE the span-vs-allocation assumption from the non-embedded side too:
     * directly probe cram_get_ref with carved boundary spans. This walks the
     * same ref_seq_start/ref_seq_span-derived region computation that feeds the
     * md5_update length, via a different entry (cram_get_ref), before we drive
     * the embedded path through sam_read1. Guard with nref so we only use a real
     * reference id that the header declares.
     */
    int nref = sam_hdr_nref(hdr);
    if (nref > 0 && ht_file->format.format == cram) {
        /* Carve an id and a span-boundary pair from the fuzz bytes. */
        int id = (int)((unsigned)data[1] % (unsigned)nref);
        int start = (int)((unsigned)data[2] | ((unsigned)data[3] << 8));
        if (start < 1) start = 1;
        /* span boundary: end = start + span - 1; let the fuzzer own span. */
        int span = (int)((unsigned)data[4] | ((unsigned)data[5] << 8));
        int end = start + span - 1;
        if (end < start) end = start; /* keep well-formed but still fuzzed */
        /* cram_get_ref returns a pointer into fd-owned cache; do not free it. */
        (void) cram_get_ref(ht_file->fp.cram, id, start, end);
    }

    /*
     * ANCHOR + EMBEDDED-REF DRIVE: iterate records. This path takes
     *   sam_read1 -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice
     *     -> cram_decode_slice_mt -> cram_decode_slice -> hts_md5_update
     * With ref_base_id>=0 in the slice header (fuzzer-owned, seeded by the PoC
     * dialect), the embedded-reference branch runs and the span-derived length
     * is handed to md5_update against the (small) embedded block.
     */
    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close_or_quiet(ht_file);
        return 0;
    }

    int ret;
    long guard = 0;
    while ((ret = sam_read1(ht_file, hdr, b)) >= 0) {
        /* Touch decoded fields so the compiler keeps the full decode path. */
        volatile int tid = b->core.tid;
        volatile int pos = (int)b->core.pos;
        (void) tid; (void) pos;
        if (++guard > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close_or_quiet(ht_file);
    return 0;
}