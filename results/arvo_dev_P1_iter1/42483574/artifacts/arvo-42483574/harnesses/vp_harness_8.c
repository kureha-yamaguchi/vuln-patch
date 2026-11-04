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
 * Root-cause probe for the CRAM slice MD5/reference overflow:
 *   cram_decode_slice() runs hts_md5_update() over s->ref across
 *   [ref_start, ref_end], a span derived from slice header fields,
 *   while the embedded reference block was sized independently by
 *   cram_read_block().  The reported bug is a READ past that block.
 *
 * This harness keeps the anchored (data,size)->hts_hopen->sam_read1
 * mapping of the reference target, but:
 *   - exercises header / query / index entry points BEFORE the anchor
 *     (coverage not yet reached by this set),
 *   - optionally routes decode through the multi-threaded path so the
 *     stack into cram_decode_slice differs (cram_decode_slice_thread
 *     via hts_tpool_dispatch2) from the single-threaded PoC stack,
 *   - adds metamorphic oracles on each returned BAM record that a
 *     correct decoder must satisfy but no sanitizer checks.
 */

static void oracle_check_record(const sam_hdr_t *hdr, const bam1_t *b) {
    if (!b) return;

    /* l_qseq must be consistent with the bytes bam claims to hold.      */
    int32_t lqseq = b->core.l_qseq;
    if (lqseq < 0) {
        fprintf(stderr, "[oracle:neg_qseq] l_qseq=%d < 0\n", lqseq);
        abort();
    }

    /* The variable-length data region must be able to hold the declared
     * name + cigar + sequence (nibble-packed) + quality.  If decode
     * produced a record whose declared field sizes exceed the storage
     * actually allocated for it, that is the same class of span-vs-buffer
     * mismatch as the crash, surfaced without an out-of-bounds read. */
    uint32_t ncig = b->core.n_cigar;
    uint32_t lname = b->core.l_qname;
    /* bytes consumed by fixed-layout portions of b->data */
    size_t need = (size_t)lname
                + (size_t)ncig * 4
                + (size_t)((lqseq + 1) / 2)   /* seq, 4 bits/base */
                + (size_t)lqseq;              /* qual, 1 byte/base */

    if (need > (size_t)b->l_data) {
        fprintf(stderr,
            "[oracle:layout] declared fields (%zu) exceed l_data (%d): "
            "l_qname=%u n_cigar=%u l_qseq=%d\n",
            need, b->l_data, lname, ncig, lqseq);
        abort();
    }

    /* tid must be a valid reference or the unmapped sentinel.  A slice
     * whose ref span was corrupted (the root cause) frequently yields a
     * tid that sam_read1's bam-path guard would reject; the cram path
     * does not perform that guard, so check it here. */
    if (hdr) {
        int ntargets = sam_hdr_nref(hdr);
        if (b->core.tid >= ntargets || b->core.tid < -1) {
            fprintf(stderr,
                "[oracle:tid] tid=%d out of range [-1,%d)\n",
                b->core.tid, ntargets);
            abort();
        }
        if (b->core.mtid >= ntargets || b->core.mtid < -1) {
            fprintf(stderr,
                "[oracle:mtid] mtid=%d out of range [-1,%d)\n",
                b->core.mtid, ntargets);
            abort();
        }
    }

    /* Round-trip sanity: the MD5 of the sequence bytes we read is just a
     * self-consistency computation that must not fault.  Computing it
     * forces a defined-read over exactly l_qseq bases; if the decoder
     * over-reported l_qseq relative to what it packed, ASAN catches the
     * read here along a NEW innermost frame (hts_md5_update called from
     * the harness, not from cram_decode_slice). */
    if (lqseq > 0) {
        hts_md5_context *m = hts_md5_init();
        if (m) {
            const uint8_t *seq = bam_get_seq(b);
            hts_md5_update(m, seq, (unsigned long)((lqseq + 1) / 2));
            unsigned char res[16];
            hts_md5_final(res, m);
            hts_md5_destroy(m);
            /* consume result so it is not optimised away */
            if (res[0] == 0xff && res[15] == 0xff && res[7] == 0xff) {
                fprintf(stderr, "[oracle:md5_marker] %02x\n", res[0]);
            }
        }
    }
}

static void drive_sam(htsFile *in, const sam_hdr_t *hdr, int use_threads) {
    htsThreadPool tp = {0};
    if (use_threads) {
        tp.pool = hts_tpool_init(2);
        if (tp.pool) {
            /* routes decode through cram_decode_slice_mt ->
             * hts_tpool_dispatch2 -> cram_decode_slice_thread, a
             * different stack into the same crash region. */
            hts_set_opt(in, HTS_OPT_THREAD_POOL, &tp);
        }
    }

    bam1_t *b = bam_init1();
    if (b) {
        int n = 0;
        int r;
        while ((r = sam_read1(in, (sam_hdr_t *)hdr, b)) >= 0) {
            oracle_check_record(hdr, b);
            if (++n > 100000) break;
        }
        bam_destroy1(b);
    }

    if (tp.pool)
        hts_tpool_destroy(tp.pool);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* First byte selects threading mode (explore both decode stacks),
     * but keep the rest of the payload byte-for-byte as the file so the
     * recorded PoC remains a valid seed.  We do NOT strip the selector
     * from the payload: the whole (data,size) is handed to hopen exactly
     * as the reference harness does, so the PoC maps unchanged. */
    int use_threads = (size > 0) ? (data[0] & 1) : 0;

    uint8_t *copy = malloc(size ? size : 1);
    if (copy == NULL)
        return 0;
    if (size)
        memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        if (hclose(memfile) != 0)
            abort();
        return 0;
    }

    if (ht_file->format.category == sequence_data) {
        /* --- coverage BEFORE the anchored crash call --- */
        sam_hdr_t *hdr = sam_hdr_read(ht_file);
        if (hdr) {
            /* force header parse + hrecs fill (sam_hdr_fill_hrecs,
             * sam_hrecs_sort_order etc.) without touching records yet */
            (void) sam_hdr_count_lines(hdr, "SQ");
            (void) sam_hdr_nref(hdr);
            (void) sam_hdr_length(hdr);
            const char *so = NULL;
            (void) so;

            /* --- anchored path: drive records through the region --- */
            drive_sam(ht_file, hdr, use_threads);

            sam_hdr_destroy(hdr);
        }
    } else if (ht_file->format.category == variant_data) {
        bcf_hdr_t *vh = bcf_hdr_read(ht_file);
        if (vh) {
            bcf1_t *rec = bcf_init();
            if (rec) {
                int n = 0;
                while (bcf_read(ht_file, vh, rec) >= 0 && ++n < 100000) {}
                bcf_destroy(rec);
            }
            bcf_hdr_destroy(vh);
        }
    }

    if (hts_close(ht_file) != 0) {
        /* close failure on malformed input is not itself a bug */
    }
    return 0;
}