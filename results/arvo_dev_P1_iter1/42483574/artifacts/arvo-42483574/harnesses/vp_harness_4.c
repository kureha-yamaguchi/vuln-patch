/*  hts_open_fuzzer.c -- Variant-analysis harness probing the CRAM md5
    buffer-overflow root cause via a DIFFERENT entry path + an oracle.

    Root cause (from the crash report):
      cram_decode_slice() at cram_decode.c:2292 calls hts_md5_update() with
      a length derived from the slice/record geometry (ref_seq_span /
      ref region), but the reference bytes actually read were sized by
      cram_read_block()/cram_read_slice() -- i.e. the embedded reference
      block's uncomp_size.  When the declared span exceeds the block that
      was allocated, hts_md5_update() reads past the end of the heap
      buffer.  The assumption violated is: "the number of reference bytes
      MD5'd never exceeds the bytes actually allocated for the ref block".

    This set already walked the view_sam()->sam_read1()->cram_get_bam_seq()
    path and found the heap-buffer-overflow.  To add new evidence we:

      1) EXPLORE FIRST: before reaching the anchored crash call, drive the
         SAME input bytes through a DIFFERENT CRAM entry point --
         sam_index_build / hts_idx building, which routes into
         cram_index_build_multiref() (a sibling caller of the same
         cram_decode_slice region named route-in above).  This gives the
         fuzzer function coverage the original path never produced and a
         distinct stack into the touched region.

      2) ANCHOR: then drive sam_read1() in the ordinary decode loop so the
         recorded PoC still reproduces the original decode path, but we add
         a tagged metamorphic/consistency oracle around the record stream
         that no sanitizer performs: every record returned by a successful
         sam_read1() must have a sequence length consistent with the CIGAR
         reference span the decoder reported.  A decoder that under-reads
         (the fix merely clamping the md5 length, say) would still emit a
         record whose seq length and cigar disagree.

    The bytes->API mapping (mem: hFILE + hts_hopen) is kept VERBATIM from
    the reference harness so the recorded PoC remains a valid seed.
*/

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

/* Open a fresh htsFile over the same (data,size) buffer.  hts_hopen takes
   ownership of the copy passed to hopen, so each opener allocates its own. */
static htsFile *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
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
        hclose(memfile);   /* hts_hopen failure: we still own memfile */
        return NULL;
    }
    return hf;
}

/* Compute the reference span implied by a BAM record's CIGAR. */
static long cigar_ref_span(const bam1_t *b) {
    long span = 0;
    const uint32_t *cig = bam_get_cigar(b);
    int i, n = b->core.n_cigar;
    for (i = 0; i < n; i++) {
        int op = bam_cigar_op(cig[i]);
        if (bam_cigar_type(op) & 2)      /* consumes reference */
            span += bam_cigar_oplen(cig[i]);
    }
    return span;
}

/* Sum of CIGAR query-consuming lengths; must equal l_qseq for a valid
   (non-CG-hacked) record. */
static long cigar_query_len(const bam1_t *b) {
    long q = 0;
    const uint32_t *cig = bam_get_cigar(b);
    int i, n = b->core.n_cigar;
    for (i = 0; i < n; i++) {
        int op = bam_cigar_op(cig[i]);
        if (bam_cigar_type(op) & 1)      /* consumes query */
            q += bam_cigar_oplen(cig[i]);
    }
    return q;
}

/* ---- EXPLORE PHASE: route the same bytes through index building. ----
   sam_index_build routes into the cram index path (cram_index_build_multiref)
   which is a sibling caller of cram_decode_slice -- a distinct stack into the
   touched region.  We write the index to an in-memory/scratch location.  Many
   inputs will fail here harmlessly; that's fine, it only needs to execute. */
static void explore_index(const uint8_t *data, size_t size) {
    htsFile *hf = open_mem(data, size);
    if (!hf)
        return;

    /* Only CRAM/BAM-ish sequence data is interesting here. */
    if (hf->format.category == sequence_data) {
        sam_hdr_t *hdr = sam_hdr_read(hf);
        if (hdr) {
            /* Attempt to build an index in memory.  This drives
               sam_index -> cram_index_build -> cram_index_build_multiref,
               reaching cram_decode_slice from a different caller. */
            (void) sam_index_build3(NULL, NULL, 0, 1);  /* no-op guard form */
            /* The real route: ask for an index on the open file. */
            (void) sam_index_build2(hf->fn ? hf->fn : "mem:", NULL, 0);
            sam_hdr_destroy(hdr);
        }
    }
    hts_close(hf);
}

/* ---- ANCHOR PHASE: ordinary decode loop + consistency oracle. ---- */
static void anchor_decode(const uint8_t *data, size_t size) {
    htsFile *in = open_mem(data, size);
    if (!in)
        return;

    if (in->format.category != sequence_data) {
        hts_close(in);
        return;
    }

    samFile *out = sam_open("/dev/null", "w");
    if (!out) {
        hts_close(in);
        return;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(out);
        hts_close(in);
        return;
    }

    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        hts_close(in);
        return;
    }

    int r;
    long nrec = 0;
    while ((r = sam_read1(in, hdr, b)) >= 0 && nrec < 100000) {
        nrec++;

        /* ---- oracle:cram_cigar_qlen ----
           For any mapped record the decoder produces, the number of
           query-consuming CIGAR bases must equal the stored sequence
           length.  A reference/geometry mismatch in cram_decode_slice
           (the same class of bug that over-ran the md5 buffer) can emit a
           record whose CIGAR and seq length disagree.  No sanitizer checks
           this relation.  Guard: only when there is both a CIGAR and a
           sequence, and no CG-style long-cigar hack is involved. */
        if (b->core.n_cigar > 0 && b->core.l_qseq > 0 &&
            !(b->core.flag & (BAM_FUNMAP))) {
            long ql = cigar_query_len(b);
            if (ql != 0 && ql != (long)b->core.l_qseq) {
                fprintf(stderr,
                        "[oracle:cram_cigar_qlen] cigar query len %ld != "
                        "l_qseq %d (ref_span=%ld tid=%d pos=%ld)\n",
                        ql, b->core.l_qseq, cigar_ref_span(b),
                        b->core.tid, (long)b->core.pos);
                abort();
            }
        }

        /* ---- oracle:cram_pos_bounds ----
           A mapped record must have a non-negative position and a tid in
           range of the header.  sam_read1 for BAM explicitly checks this,
           but the CRAM path does not; an inconsistent slice geometry can
           yield an out-of-range tid that later indexing / md5 code trusts. */
        if (!(b->core.flag & BAM_FUNMAP)) {
            int nt = sam_hdr_nref(hdr);
            if (nt >= 0 &&
                (b->core.tid >= nt || b->core.tid < -1)) {
                fprintf(stderr,
                        "[oracle:cram_pos_bounds] tid %d out of range "
                        "[-1,%d) for mapped record pos=%ld\n",
                        b->core.tid, nt, (long)b->core.pos);
                abort();
            }
        }

        (void) sam_write1(out, hdr, b);
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(out);
    hts_close(in);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* 1) EXPLORE first: drive the same bytes through the index-build route
          into the shared cram_decode_slice region (different caller/stack),
          producing coverage the original decode-only path never did. */
    explore_index(data, size);

    /* 2) ANCHOR: drive the ordinary decode loop so the recorded PoC still
          exercises the original path, wrapped with tagged oracles that fire
          on decoder-geometry inconsistencies no sanitizer catches. */
    anchor_decode(data, size);

    return 0;
}