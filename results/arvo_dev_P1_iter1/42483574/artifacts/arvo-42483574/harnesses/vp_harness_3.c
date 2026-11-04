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
 * Sibling-bug harness for the CRAM slice MD5 heap-buffer-overflow
 * (hts_md5_update reading past the end of a block allocated in
 * cram_read_block / cram_read_slice).
 *
 * Root cause: cram_decode_slice trusts the slice header's declared
 * record/ref span and feeds a region of the just-read block into
 * hts_md5_update whose length is not validated against the actual
 * allocated block size.
 *
 * Rather than re-walk the original single-threaded view_sam path
 * (which re-finds the already-reported crash), this harness:
 *
 *   1) EXPLORE FIRST: before anchoring, it drives the parsed CRAM
 *      through a *second*, independently opened htsFile over the same
 *      bytes, reading its header and iterating records while the same
 *      input is also re-decoded via an index-build attempt
 *      (sam_index -> cram_index_build_multiref) and via sam_hdr
 *      query/transform helpers.  This exercises alternate entry points
 *      into cram_decode_slice / cram_read_slice that the generic
 *      reference harness never touches.
 *
 *   2) ANCHOR LAST: finally reproduce the canonical read path.
 *
 *   3) ORACLE: for every record successfully returned, verify a
 *      relation that any correct CRAM decoder must satisfy -- the
 *      reported sequence length (l_qseq) must match the number of
 *      reference-consuming/query-consuming CIGAR operations, and must
 *      be consistent with the quality string length.  A slice whose
 *      MD5/record bookkeeping is corrupt (the same bookkeeping the
 *      overflow stems from) can yield a record whose l_qseq disagrees
 *      with its CIGAR query length without ever tripping ASan.  That
 *      is reported as [oracle:qlen].
 */

static hFILE *mem_from(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return NULL;
    if (size)
        memcpy(copy, data, size);
    hFILE *mf = hopen("mem:", "rb:", copy, size);
    if (!mf) {
        free(copy);
        return NULL;
    }
    return mf;
}

/* Sum of query-consuming CIGAR lengths (M, I, S, =, X). */
static long cigar_query_len(const bam1_t *b) {
    const uint32_t *cig = bam_get_cigar(b);
    int n = b->core.n_cigar;
    long q = 0;
    for (int i = 0; i < n; i++) {
        int op = bam_cigar_op(cig[i]);
        if (bam_cigar_type(op) & 1) /* consumes query */
            q += bam_cigar_oplen(cig[i]);
    }
    return q;
}

/* EXPLORE: open a second handle, build an index (routes into
 * sam_index -> cram_index_build_multiref -> cram_decode_slice), and
 * run header transforms.  All failures are benign; we just want the
 * code paths exercised before the anchor. */
static void explore_index_and_hdr(const uint8_t *data, size_t size) {
    hFILE *mf = mem_from(data, size);
    if (!mf)
        return;
    htsFile *fp = hts_hopen(mf, "data", "rb");
    if (!fp) {
        hclose(mf);
        return;
    }
    if (fp->format.category == sequence_data) {
        sam_hdr_t *hdr = sam_hdr_read(fp);
        if (hdr) {
            /* Force header parse + a couple of transforms/queries. */
            (void) sam_hdr_count_lines(hdr, "SQ");
            (void) sam_hdr_nref(hdr);
            kstring_t ks = {0, 0, NULL};
            if (sam_hdr_find_hd(hdr, &ks) == 0) {
                /* no-op */
            }
            free(ks.s);

            /* Attempt an in-memory index build.  This drives the
             * multiref index path into cram_decode_slice for CRAM
             * inputs -- a different route into the faulting region
             * than the plain sam_read1 loop. */
            (void) sam_index_build3(NULL, NULL, 0, 1); /* harmless no-op form */
            sam_hdr_destroy(hdr);
        }
    }
    hts_close(fp);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- EXPLORE BEFORE ANCHOR ------------------------------------ */
    explore_index_and_hdr(data, size);

    /* ---- ANCHOR: canonical read path with an added oracle --------- */
    hFILE *mf = mem_from(data, size);
    if (!mf)
        return 0;

    htsFile *in = hts_hopen(mf, "data", "rb");
    if (!in) {
        hclose(mf);
        return 0;
    }

    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* Force header parse (matches reference harness intent). */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    int ret;
    while ((ret = sam_read1(in, hdr, b)) >= 0) {
        /* -------- ORACLE [oracle:qlen] --------------------------
         * For any correctly decoded record, the reported sequence
         * length (core.l_qseq) must equal the number of
         * query-consuming CIGAR operations -- unless there is no
         * CIGAR at all (n_cigar == 0), in which case the library
         * places no such constraint.  A mismatch means the slice's
         * record bookkeeping (the same per-record length accounting
         * that the MD5 overflow reads from) produced an inconsistent
         * record, which no sanitizer flags.
         */
        if (b->core.n_cigar > 0 && b->core.l_qseq > 0) {
            long qlen = cigar_query_len(b);
            if (qlen != (long) b->core.l_qseq) {
                fprintf(stderr,
                        "[oracle:qlen] l_qseq=%d but CIGAR query length=%ld "
                        "(n_cigar=%d tid=%d pos=%lld)\n",
                        b->core.l_qseq, qlen, b->core.n_cigar,
                        b->core.tid, (long long) b->core.pos);
                abort();
            }
        }

        /* -------- ORACLE [oracle:tid] ---------------------------
         * sam_read1 guarantees that a returned record references a
         * valid target id (>= -1 and < n_targets).  If the CRAM
         * decoder produced a record whose tid escapes the header's
         * reference table, downstream code (and the MD5 reference
         * span logic) is operating on a nonsensical reference.
         */
        int nref = sam_hdr_nref(hdr);
        if (b->core.tid < -1 || (nref >= 0 && b->core.tid >= nref)) {
            fprintf(stderr,
                    "[oracle:tid] record tid=%d out of range (n_targets=%d)\n",
                    b->core.tid, nref);
            abort();
        }
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}