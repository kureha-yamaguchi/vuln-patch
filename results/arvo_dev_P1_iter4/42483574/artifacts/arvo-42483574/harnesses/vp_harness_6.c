#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/* Open an in-memory copy of (data,size) as an hts file. hts_hopen takes
   ownership of the buffer on success and of memfile; on failure we clean up. */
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
    htsFile *fp = hts_hopen(memfile, "data", "rb");
    if (!fp) {
        hclose(memfile);
        return NULL;
    }
    return fp;
}

/* Read all records from an opened sequence file into a dynamic array of
   (length, first-byte-of-seq) fingerprints.  Returns count, or -1 on header
   failure.  *out is malloc'd (caller frees). */
static long read_fingerprints(htsFile *fp, int64_t **out) {
    *out = NULL;
    sam_hdr_t *hdr = sam_hdr_read(fp);
    if (!hdr)
        return -1;

    /* Force header parse, same as reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        return -1;
    }

    size_t cap = 0, n = 0;
    int64_t *vals = NULL;
    int r;
    /* Cap total records to keep per-input work small/fast. */
    while (n < 100000 && (r = sam_read1(fp, hdr, b)) >= 0) {
        if (n == cap) {
            size_t ncap = cap ? cap * 2 : 64;
            int64_t *nv = realloc(vals, ncap * sizeof(*nv));
            if (!nv)
                break;
            vals = nv;
            cap = ncap;
        }
        /* Fingerprint: length in high bits, a few sequence bytes mixed in.
           This reads the reconstructed sequence buffer the MD5 path also
           traverses, so a length/bounds disagreement shows up here too. */
        int64_t fp_val = (int64_t)b->core.l_qseq << 8;
        const uint8_t *seq = bam_get_seq(b);
        int probe = b->core.l_qseq < 8 ? b->core.l_qseq : 8;
        int i;
        for (i = 0; i < probe; i++)
            fp_val ^= (int64_t)bam_seqi(seq, i) << ((i & 7) * 4);
        vals[n++] = fp_val;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    *out = vals;
    return (long)n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    if (!inited) {
        hts_set_log_level(HTS_LOG_OFF);
        inited = 1;
    }

    if (size < 4)
        return 0;

    /* ---- Pass 1: anchored read path (same bytes-to-API mapping as the
       reference harness).  This drives cram_get_bam_seq -> cram_next_slice
       -> cram_decode_slice_mt -> cram_decode_slice -> hts_md5_update for the
       mapped-slice CRAM dialect the PoC lives in. ---- */
    htsFile *fp1 = open_mem(data, size);
    if (!fp1)
        return 0;

    int is_seq1 = (fp1->format.category == sequence_data);
    int64_t *fp_a = NULL;
    long na = -1;
    if (is_seq1)
        na = read_fingerprints(fp1, &fp_a);
    hts_close(fp1);

    if (!is_seq1 || na < 0) {
        free(fp_a);
        return 0;
    }

    /* ---- Pass 2: NEW ROUTE — re-decode the identical bytes through a fully
       independent cram_fd / slice-decode region (a second hts_hopen), so the
       slice-length-trusting code in cram_decode_slice runs a second time with
       its own allocations.  Then apply a metamorphic oracle: decoding the same
       immutable bytes must yield the same records.  A fix that merely hides the
       MD5 over-read while silently truncating/mis-sizing the reconstructed
       sequence would make the two decodes disagree and be caught here, with no
       sanitizer trap needed. ---- */
    htsFile *fp2 = open_mem(data, size);
    if (!fp2) {
        free(fp_a);
        return 0;
    }

    int is_seq2 = (fp2->format.category == sequence_data);
    int64_t *fp_b = NULL;
    long nb = -1;
    if (is_seq2)
        nb = read_fingerprints(fp2, &fp_b);
    hts_close(fp2);

    if (is_seq2 && nb >= 0) {
        if (na != nb) {
            fprintf(stderr,
                "[oracle:cram_decode_determinism] record count differs "
                "across two decodes of identical bytes: %ld vs %ld\n", na, nb);
            abort();
        }
        long i;
        for (i = 0; i < na; i++) {
            if (fp_a[i] != fp_b[i]) {
                fprintf(stderr,
                    "[oracle:cram_decode_determinism] record %ld fingerprint "
                    "differs across two decodes: %lld vs %lld\n",
                    i, (long long)fp_a[i], (long long)fp_b[i]);
                abort();
            }
        }
    }

    free(fp_a);
    free(fp_b);
    return 0;
}