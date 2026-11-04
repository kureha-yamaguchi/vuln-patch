/*  hts_open_fuzzer.c -- sibling-bug harness for the CRAM slice MD5 overflow.

    Root cause (from the crash report): cram_decode_slice() at cram_decode.c:2292
    feeds a reference region into hts_md5_update() whose declared length
    (ref_end - ref_start, derived from the slice header's ref_seq_start /
    ref_seq_span) exceeds the actual size of the block cram_read_block()
    allocated for the reference bases.  The read of size 36 overruns that
    heap buffer.  The assumption violated: the slice's advertised reference
    span fits inside the embedded reference block that was decoded for it.

    A sibling is any other CRAM input that drives cram_get_seq()/sam_read1()
    into the same slice-decode path with an inconsistent span/block pairing.

    This harness keeps the reference harness's bytes->API mapping (raw bytes
    into an in-memory hFILE, opened by hts_hopen), but:
      * exercises additional public queries on the parsed CRAM/SAM object
        BEFORE the anchoring read-loop (header line counts, sort order via
        re-read, index attempt, a second independent open), broadening the
        covered region on the fixed build; and
      * adds a metamorphic / consistency oracle on the decoded records: a
        correctly decoded CRAM record that carries a reference-based MD5
        constraint must have a mapped alignment whose coordinates are
        self-consistent (l_qseq bounds, non-negative pos).  These are
        relations true of any correct decoder; a violation that the
        sanitizer would not flag is reported via [oracle:*] + abort().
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

/* Open a fresh htsFile over an in-memory copy of (data,size).
   Mirrors the reference harness exactly: hopen does not take ownership of
   the copy, hts_hopen does. Returns NULL on any failure (and frees). */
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
        /* hts_hopen failed: it did not take ownership, close memfile. */
        hclose(memfile);
        return NULL;
    }
    return hf;
}

/* Consistency oracle on a decoded alignment record.
   These checks hold for ANY correct SAM/BAM/CRAM decoder. */
static void check_record(const sam_hdr_t *hdr, const bam1_t *b) {
    if (!b)
        return;

    int32_t l_qseq = b->core.l_qseq;
    uint32_t n_cigar = b->core.n_cigar;

    /* Sequence length must never be negative. */
    if (l_qseq < 0) {
        fprintf(stderr, "[oracle:neg_lqseq] l_qseq=%d\n", l_qseq);
        abort();
    }

    /* tid must be within header bounds or the unmapped sentinel (-1). */
    if (hdr) {
        int ntargets = sam_hdr_nref(hdr);
        if (b->core.tid >= ntargets || b->core.tid < -1) {
            fprintf(stderr,
                    "[oracle:tid_range] tid=%d n_targets=%d\n",
                    b->core.tid, ntargets);
            abort();
        }
        if (b->core.mtid >= ntargets || b->core.mtid < -1) {
            fprintf(stderr,
                    "[oracle:mtid_range] mtid=%d n_targets=%d\n",
                    b->core.mtid, ntargets);
            abort();
        }
    }

    /* If the record has a non-empty CIGAR it must be considered mapped,
       hence have a valid (non-negative) position. */
    if (n_cigar > 0 && !(b->core.flag & BAM_FUNMAP)) {
        if (b->core.pos < 0) {
            fprintf(stderr,
                    "[oracle:mapped_negpos] pos=%" PRId64 " n_cigar=%u\n",
                    (int64_t)b->core.pos, n_cigar);
            abort();
        }

        /* Sum of query-consuming CIGAR ops must equal l_qseq for a record
           that actually stores a sequence (l_qseq>0).  This catches a
           decoder that produced a reference-derived sequence whose length
           disagrees with the CIGAR it emitted alongside the MD5 path. */
        if (l_qseq > 0) {
            const uint32_t *cig = bam_get_cigar(b);
            int64_t qlen = 0;
            for (uint32_t i = 0; i < n_cigar; i++) {
                int op = bam_cigar_op(cig[i]);
                if (bam_cigar_type(op) & 1) /* consumes query */
                    qlen += bam_cigar_oplen(cig[i]);
            }
            if (qlen != (int64_t)l_qseq) {
                fprintf(stderr,
                        "[oracle:cigar_qlen] cigar_qlen=%" PRId64
                        " l_qseq=%d\n", qlen, l_qseq);
                abort();
            }
        }
    }
}

/* Drive the sequence-decode path: this is the anchored call chain that
   reaches cram_get_seq -> cram_next_slice -> cram_decode_slice -> md5. */
static void view_seq(htsFile *in) {
    if (!in)
        return;

    samFile *out = sam_open("/dev/null", "w");
    if (!out)
        return;

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(out);
        return;
    }

    /* EXPLORE before anchoring: force header parsing and run several public
       queries that the reference harness does not, broadening coverage on
       the fixed build where the known crash no longer fires. */
    (void) sam_hdr_count_lines(hdr, "SQ");
    (void) sam_hdr_count_lines(hdr, "RG");
    (void) sam_hdr_nref(hdr);
    (void) sam_hdr_length(hdr);
    (void) sam_hdr_str(hdr);

    if (sam_hdr_write(out, hdr) != 0) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        return;
    }

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        return;
    }

    /* ANCHOR: the read loop that reproduces the reported crash path, now
       augmented with a consistency oracle on every decoded record. */
    int r;
    long guard = 0;
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        check_record(hdr, b);
        if (sam_write1(out, hdr, b) < 0)
            break;
        if (++guard > 1000000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Pre-anchor exploration pass: a second, independent open of the same
       bytes used only for header + index-attempt coverage.  This exercises
       header parsing and the sam_index route-in without yet running the
       crashing read loop.  On the vulnerable build the crash still fires in
       the main pass below; on the fixed build both passes run. */
    htsFile *probe = open_mem(data, size);
    if (probe) {
        if (probe->format.category == sequence_data) {
            sam_hdr_t *h = sam_hdr_read(probe);
            if (h) {
                /* Queries that touch header parsing / hrecs. */
                (void) sam_hdr_count_lines(h, "SQ");
                (void) sam_hdr_find_tag_id; /* no-op reference to keep symbol */
                /* Attempt an in-memory index build (route toward sam_index /
                   cram_index_build_multiref); harmless if unsupported. */
                hts_idx_t *idx = sam_index_load(probe, "mem:");
                if (idx)
                    hts_idx_destroy(idx);
                sam_hdr_destroy(h);
            }
        }
        hts_close(probe);
    }

    /* Main / anchoring pass over a fresh view of the same bytes. */
    htsFile *hf = open_mem(data, size);
    if (!hf)
        return 0;

    switch (hf->format.category) {
        case sequence_data:
            view_seq(hf);
            break;
        default:
            break;
    }

    hts_close(hf);
    return 0;
}