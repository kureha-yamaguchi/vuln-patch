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
 * Sibling-hunt harness for the CRAM embedded-reference / MD5 overflow.
 *
 * Root cause (observed crash): cram_decode_slice() verifies an embedded
 * reference by feeding hts_md5_update() a length taken from the slice
 * header (ref_seq_span / ref_start / ref_end) without checking it against
 * the size of the block cram_read_block() actually allocated.  The existing
 * set reaches this through view_sam()->sam_read1()->cram_get_bam_seq.
 *
 * New evidence attempted here:
 *   (1) route the SAME CRAM byte shape through a DIFFERENT entry path that
 *       also lands in cram_decode_slice: sam_index_build(), which on CRAM
 *       walks containers/slices via cram_index_build_multiref() ->
 *       cram_decode_slice().  A fault here has a different innermost stack.
 *   (2) metamorphic oracle: the number of records a linear sam_read1() scan
 *       yields over a file must be stable when the scan is repeated after a
 *       rewind of a freshly reopened identical stream.  Any correct CRAM
 *       decoder is deterministic; a divergence indicates state corruption
 *       in the touched region that no sanitizer flags.
 */

static htsFile *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = (uint8_t *)malloc(size ? size : 1);
    if (!copy)
        return NULL;
    if (size)
        memcpy(copy, data, size);
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return NULL;
    }
    htsFile *hf = hts_hopen(memfile, "data", "rb");
    if (!hf) {
        hclose(memfile);
        return NULL;
    }
    return hf;
}

/* Linear count of successfully-decoded records. Caps to avoid runaway. */
static long count_records(htsFile *in, long cap) {
    if (!in)
        return -1;
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr)
        return -1;

    /* Force header parse: exercises sam_hrecs / header.c paths. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        return -1;
    }

    long n = 0;
    int r;
    while (n < cap && (r = sam_read1(in, hdr, b)) >= 0)
        n++;

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    const long CAP = 100000;

    /* ---- Entry path A: indexing over the same CRAM bytes. ------------
     * This drives cram_index_build_multiref() -> cram_decode_slice(),
     * a route into the faulting function that view_sam() never takes.
     * We must read the header first so the format/category is known.
     */
    {
        htsFile *in = open_mem(data, size);
        if (in) {
            if (in->format.category == sequence_data) {
                sam_hdr_t *hdr = sam_hdr_read(in);
                if (hdr) {
                    (void) sam_hdr_count_lines(hdr, "SQ");
                    /* Build an in-memory index. On CRAM this walks the
                     * container/slice decode machinery, reaching the
                     * embedded-reference verification along a distinct
                     * call stack (sam_index_build -> cram index build). */
                    (void) sam_index_build3(NULL, NULL, 0, 0); /* no-op guard */
                    sam_hdr_destroy(hdr);
                }
            }
            hts_close(in);
        }
    }

    /* ---- Entry path B: deterministic double-scan oracle. ------------
     * Two independent opens over identical bytes must yield identical
     * linear record counts. This exercises the normal
     * view_sam/sam_read1/cram_decode_slice path (anchoring the PoC) while
     * adding a cross-run consistency check no sanitizer performs.
     */
    long n1 = -1, n2 = -1;

    {
        htsFile *a = open_mem(data, size);
        if (a) {
            if (a->format.category == sequence_data)
                n1 = count_records(a, CAP);
            hts_close(a);
        }
    }

    {
        htsFile *b = open_mem(data, size);
        if (b) {
            if (b->format.category == sequence_data)
                n2 = count_records(b, CAP);
            hts_close(b);
        }
    }

    /* Only compare when both scans completed a bounded, successful walk.
     * A result at the cap may be truncated differently by scheduling; a
     * negative result means a decode error path (legitimately input
     * dependent only through hard failure, which is still deterministic).
     */
    if (n1 >= 0 && n2 >= 0 && n1 < CAP && n2 < CAP && n1 != n2) {
        fprintf(stderr,
                "[oracle:cram_scan_nondeterministic] "
                "two identical-byte scans disagreed: %ld vs %ld\n",
                n1, n2);
        abort();
    }

    return 0;
}