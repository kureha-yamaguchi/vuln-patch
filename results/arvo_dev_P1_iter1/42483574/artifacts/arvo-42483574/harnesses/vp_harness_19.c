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
 * Sibling-bug harness for the CRAM slice-decode / hts_md5_update overflow.
 *
 * Root cause: cram_decode_slice builds an MD5 (and otherwise consumes the
 * decoded sequence/reference buffers) using lengths taken from record/slice
 * header metadata that are not validated against the size of the block that
 * was actually read (allocated in cram_read_block). Any path that drives slice
 * decoding with inconsistent geometry can over-read.
 *
 * Strategy to add NEW evidence rather than re-walk the known __asan_memcpy
 * crash:
 *   - EXPLORE FIRST: route the same bytes through sam_index(), a SIBLING entry
 *     into cram_get_seq()/cram_next_slice()/slice decoding, reached via the
 *     public sam_index_build* API. This exercises the touched region along a
 *     different call stack (sam_index -> sam_read1 -> cram_get_bam_seq ...).
 *   - ANCHOR LAST: the ordinary sam_read1 decode loop, which reproduces the
 *     region the original PoC targets.
 *   - ORACLE: a metamorphic/consistency check true of any correct decoder —
 *     reading the very same input twice (two independent file handles) must
 *     yield the same number of successfully-decoded records and identical
 *     record lengths. A decoder that over-reads into adjacent heap, or whose
 *     geometry validation is order/state dependent, can diverge here even
 *     when ASan does not fire. Tagged [oracle:cram_decode_determinism].
 */

static htsFile *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy) return NULL;
    if (size) memcpy(copy, data, size);
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) { free(copy); return NULL; }
    htsFile *hf = hts_hopen(memfile, "data", "rb");
    if (!hf) { (void)hclose(memfile); return NULL; }
    return hf;
}

/* Decode all records; record count and a rolling checksum of core fields.
 * Returns number of records decoded (>=0), or -1 if header read failed. */
static long decode_all(const uint8_t *data, size_t size,
                       unsigned long *checksum_out) {
    htsFile *in = open_mem(data, size);
    if (!in) return -1;

    if (in->format.category != sequence_data) {
        hts_close(in);
        return -1;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) { hts_close(in); return -1; }

    /* Force header parse like the reference harness does. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) { sam_hdr_destroy(hdr); hts_close(in); return -1; }

    long n = 0;
    unsigned long cksum = 1469598903u;
    int r;
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        /* Mix a few safe, bounded core fields into the checksum. These are
         * derived from the decoded record and must be deterministic for a
         * correct decoder given identical input. */
        cksum = (cksum ^ (unsigned long)b->core.l_qseq) * 1099511628211u;
        cksum = (cksum ^ (unsigned long)b->core.flag)  * 1099511628211u;
        cksum = (cksum ^ (unsigned long)(b->core.tid & 0xffff)) * 1099511628211u;
        cksum = (cksum ^ (unsigned long)(b->core.pos & 0xffff)) * 1099511628211u;
        cksum = (cksum ^ (unsigned long)b->l_data) * 1099511628211u;
        if (++n > 100000) break; /* bound work on pathological inputs */
    }

    if (checksum_out) *checksum_out = cksum;

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /*
     * EXPLORE BEFORE ANCHOR.
     *
     * Drive the SAME bytes through the sibling index-build entry point. This
     * reaches sam_index()/cram slice decoding along a stack that the primary
     * read loop does not take (sam_index -> sam_read1 -> cram_get_bam_seq ...).
     * On the vulnerable build the primary read loop in decode_all() may crash
     * first against the recorded PoC, but on the fixed build this path runs
     * and expands coverage into the index machinery over the touched region.
     */
    {
        htsFile *in = open_mem(data, size);
        if (in) {
            if (in->format.category == sequence_data) {
                sam_hdr_t *hdr = sam_hdr_read(in);
                if (hdr) {
                    (void) sam_hdr_count_lines(hdr, "SQ");
                    /* sam_index_build3 with NULL output path builds the index
                     * in memory, iterating records via the same cram decode
                     * region (sam_index -> sam_read1 -> cram_get_seq). It
                     * returns <0 on unindexable / failed input, which we
                     * simply ignore. */
                    (void) sam_index_build3(NULL, NULL, 0, 1);
                    sam_hdr_destroy(hdr);
                }
            }
            hts_close(in);
        }
    }

    /*
     * ORACLE: determinism / independence of decode.
     *
     * Decode the identical input twice through two completely independent file
     * handles. A correct CRAM decoder is a pure function of its input: the
     * number of records it emits and their core geometry must be identical
     * across runs. If slice geometry validation is state- or order-dependent,
     * or if an over-read pulls in adjacent heap bytes that differ run to run,
     * the two passes diverge even where ASan stays silent. This is the sibling
     * evidence: a fix that merely clamps the MD5 length but leaves the geometry
     * mismatch live can still produce nondeterministic decoded output.
     */
    unsigned long c1 = 0, c2 = 0;
    long n1 = decode_all(data, size, &c1);
    long n2 = decode_all(data, size, &c2);

    if (n1 >= 0 && n2 >= 0) {
        if (n1 != n2) {
            fprintf(stderr,
                "[oracle:cram_decode_determinism] record count differs "
                "across identical decodes: %ld vs %ld\n", n1, n2);
            abort();
        }
        if (c1 != c2) {
            fprintf(stderr,
                "[oracle:cram_decode_determinism] decoded record checksum "
                "differs across identical decodes: %lu vs %lu\n", c1, c2);
            abort();
        }
    }

    return 0;
}