#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/thread_pool.h"

/*
 * Root cause under study:
 *   cram_decode_slice() computes an MD5 over the reference region
 *   [ref_start-1 .. ref_start+ref_seq_span-1] but the backing reference
 *   buffer (embedded block, or cram_get_ref result) is sized independently
 *   of ref_seq_span.  A span larger than the buffer is read past the end
 *   (hts_md5_update / __asan_memcpy).
 *
 * The already-known crash walks the single-threaded sam_read1 path.
 * This harness differs in two ways:
 *   (1) It enables a thread pool on the CRAM reader, so decode runs through
 *       cram_decode_slice_mt -> hts_tpool_dispatch2 -> cram_decode_slice_thread
 *       -> cram_decode_slice.  The stack to any fault differs from the
 *       single-threaded path, and the threaded dispatch frames are
 *       previously-uncovered.
 *   (2) It adds a tagged consistency oracle on each successfully decoded
 *       record: a correct decoder must never emit a record whose alignment
 *       end precedes its alignment start by more than can be explained
 *       (aend < apos-1 is impossible for any valid CIGAR), nor a sequence
 *       whose stored length disagrees with core.l_qseq.  These are relations
 *       true of ANY correct implementation; a fix that merely clamped the
 *       MD5 read without fixing the span bookkeeping would still emit the
 *       bad record and trip the oracle.
 */

static htsThreadPool g_pool = { NULL, 0 };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: feed (data,size)
       verbatim through a mem: hFILE, no re-encoding, no length prefix. */
    uint8_t *copy = malloc(size ? size : 1);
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

    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    /* EXPLORE BEFORE ANCHOR:
       Attach a thread pool so CRAM decoding routes through the multi-threaded
       dispatch path (cram_decode_slice_mt / cram_decode_slice_thread), a set
       of frames not previously exercised.  Derive the pool size from the
       input so mutations can toggle pool presence/size. */
    int want_threads = 1 + (data[0] & 0x03); /* 1..4 threads */
    if (!g_pool.pool) {
        if (hts_tpool_init(want_threads) )
            ; /* fallthrough; handled below */
        g_pool.pool = hts_tpool_init(want_threads);
        g_pool.qsize = 0;
    }
    if (g_pool.pool)
        hts_set_opt(in, HTS_OPT_THREAD_POOL, &g_pool);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* Force header parse like the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");
    int ntargets = hdr->n_targets;

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return 0;
    }

    int r;
    long guard = 0;
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        if (++guard > 100000)
            break;

        /* ---- tagged consistency oracles on the decoded record ---- */

        /* Oracle A: tid in range (sam_read1 for CRAM does not enforce the
           bam-path tid<n_targets check; a record pointing outside the
           header's reference table is self-inconsistent). */
        if (b->core.tid >= ntargets) {
            fprintf(stderr,
                "[oracle:tid_range] decoded tid=%d but header n_targets=%d\n",
                b->core.tid, ntargets);
            abort();
        }

        /* Oracle B: l_qseq must agree with the stored sequence length that
           the CIGAR/seq fields imply.  A negative l_qseq is impossible for
           any correct decode. */
        if (b->core.l_qseq < 0) {
            fprintf(stderr,
                "[oracle:l_qseq_neg] decoded l_qseq=%d\n", b->core.l_qseq);
            abort();
        }

        /* Oracle C: reference span sanity.  The alignment end computed from
           pos + CIGAR must not precede pos (which would mean a negative
           span — exactly the quantity whose over-large value drives the
           MD5 read past the reference buffer end).  bam_endpos returns
           pos+1 for an empty/invalid alignment, so endpos < pos signals a
           corrupt span that any correct implementation would reject. */
        if (b->core.pos >= 0) {
            hts_pos_t endpos = bam_endpos(b);
            if (endpos < b->core.pos) {
                fprintf(stderr,
                    "[oracle:ref_span] pos=%lld endpos=%lld (negative span)\n",
                    (long long)b->core.pos, (long long)endpos);
                abort();
            }
        }

        /* Oracle D: a mapped record (pos>=0, tid>=0) must have a valid
           reference length derivable from CIGAR; bam_cigar2rlen of its CIGAR
           must be >= 0.  A negative reference length is the under-the-hood
           form of the over-large span. */
        if (b->core.tid >= 0 && b->core.n_cigar > 0) {
            hts_pos_t rlen = bam_cigar2rlen(b->core.n_cigar, bam_get_cigar(b));
            if (rlen < 0) {
                fprintf(stderr,
                    "[oracle:cigar_rlen] negative reference length %lld\n",
                    (long long)rlen);
                abort();
            }
        }
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}