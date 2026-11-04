#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H4 route: drive the CRAM decode region (cram_decode_slice -> hts_md5_update)
 * through a DIFFERENT public entry point than the accepted harnesses.
 *
 * Accepted harnesses enter via plain sam_read1() loops and via sam_index*.
 * This one enters via the ITERATOR API: sam_itr_queryi() with HTS_IDX_START
 * on a whole-file / multiref range, then sam_itr_next().  That path exercises
 * cram_next_slice()'s range-handling (fd->range.refid == -2 / multiref
 * containers) which feeds exactly the ref_seq_start/ref_seq_span fields that
 * cram_decode_slice() trusts when sizing the MD5'd reference region.
 *
 * It does NOT call sam_index_build* (which asserts on bad content type),
 * and it adds an ORACLE: any record returned by a correct decoder must have
 * a reference id within the header's target range and a mapped position that
 * does not run past the declared target length.  A span-vs-block mismatch
 * that the reported fix only papered over at the MD5 site can still leave an
 * inconsistent decoded record here.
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

    if (size < 4)
        return 0;

    /* Anchor: same bytes-to-API mapping as the reference harness. */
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

    /* Force header parsing. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    int n_targets = hdr->n_targets;

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    /*
     * NEW ROUTE: the iterator entry point.  sam_itr_queryi with HTS_IDX_START
     * sets up a whole-file iterator; for CRAM this drives cram decoding with
     * fd->range covering the multiref case.  This public entry point
     * (sam_itr_queryi / sam_itr_next / hts_itr_destroy) is used by no
     * accepted harness in this set.
     *
     * No on-disk index is required for the HTS_IDX_START whole-file case, so
     * this does NOT hit the index-build assert path.
     */
    hts_idx_t *idx = NULL; /* whole-file start does not need a loaded index */
    hts_itr_t *itr = sam_itr_queryi(idx, HTS_IDX_START, 0, 0);

    if (itr) {
        int ret;
        long guard = 0;
        while ((ret = sam_itr_next(in, itr, b)) >= 0) {
            /* ---- ORACLE: decoded record must be self-consistent ---- */
            int tid = b->core.tid;
            if (tid >= 0) {
                if (tid >= n_targets) {
                    fprintf(stderr,
                            "[oracle:tid_range] decoded tid=%d >= n_targets=%d\n",
                            tid, n_targets);
                    abort();
                }
                hts_pos_t tlen = (hts_pos_t) sam_hdr_tid2len(hdr, tid);
                if (tlen > 0) {
                    /* A mapped record's start must lie within the reference;
                     * the reference span that cram_decode_slice hashed is
                     * derived from these same coordinates, so a start beyond
                     * the declared target length signals the span/record
                     * disagreement at the heart of this bug class. */
                    if (b->core.pos > tlen) {
                        fprintf(stderr,
                                "[oracle:pos_overrun] tid=%d pos=%lld tlen=%lld\n",
                                tid, (long long)b->core.pos,
                                (long long)tlen);
                        abort();
                    }
                }
            }
            if (++guard > 100000)
                break;
        }
        hts_itr_destroy(itr);
    } else {
        /*
         * If the iterator could not be built for this input (common for
         * non-indexed CRAM / unusual formats), still drive the same bytes
         * through the plain decode so the multiref slice path is exercised,
         * applying the same oracle.
         */
        int ret;
        long guard = 0;
        while ((ret = sam_read1(in, hdr, b)) >= 0) {
            int tid = b->core.tid;
            if (tid >= 0) {
                if (tid >= n_targets) {
                    fprintf(stderr,
                            "[oracle:tid_range] decoded tid=%d >= n_targets=%d\n",
                            tid, n_targets);
                    abort();
                }
                hts_pos_t tlen = (hts_pos_t) sam_hdr_tid2len(hdr, tid);
                if (tlen > 0 && b->core.pos > tlen) {
                    fprintf(stderr,
                            "[oracle:pos_overrun] tid=%d pos=%lld tlen=%lld\n",
                            tid, (long long)b->core.pos,
                            (long long)tlen);
                    abort();
                }
            }
            if (++guard > 100000)
                break;
        }
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}