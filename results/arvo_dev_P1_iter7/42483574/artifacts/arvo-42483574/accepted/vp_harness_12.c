#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/cram.h"

/*
 * H8: cram_get_seq iterating s->crecs.
 *
 * Root cause under test: a CRAM slice's file-supplied num_records (used to
 * malloc s->crecs) is trusted; cram_get_seq then indexes crecs[curr_rec] up
 * to max_rec. If num_records (file controlled) disagrees with the number of
 * records actually decoded, the trust-the-count assumption yields OOB access.
 *
 * Route taken (distinct from the accepted set): we drive the SAME CRAM v2
 * bytes through sam_read1's record iteration, but we vary the CRAM decode
 * options via hts_set_opt(CRAM_OPT_REQUIRED_FIELDS) carved from the fuzz
 * input (a path the generic view_sam harness never exercises), and we run
 * the iteration TWICE on a freshly re-opened handle to apply an idempotence
 * oracle on the observed record count. That forces cram_get_seq's crecs
 * walk under two different required-field masks and two independent decodes.
 */

static int opened_once = 0;

/* Open a CRAM/SAM/BAM stream from an in-memory copy of (data,size). */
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
    htsFile *fp = hts_hopen(memfile, "data", "rb");
    if (!fp) {
        hclose(memfile);
        return NULL;
    }
    return fp;
}

/* Iterate all records; return count read (>=0) or -1 if header failed. */
static long iterate_records(htsFile *fp, int required_fields) {
    if (!fp)
        return -1;

    /* Only meaningful for CRAM, but harmless to set otherwise:
       guard on category to avoid tripping on non-CRAM formats. */
    if (fp->format.format == cram) {
        /* required_fields drives the no_ref / embedded-ref decode branches
           inside cram_decode_slice, reached via cram_get_seq. Give the
           fuzzer the full range of masks. */
        (void)hts_set_opt(fp, CRAM_OPT_REQUIRED_FIELDS, required_fields);
    }

    sam_hdr_t *hdr = sam_hdr_read(fp);
    if (!hdr)
        return -1;

    /* Force header parsing, matching the reference harness. */
    (void)sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        return -1;
    }

    long n = 0;
    /* Bound iterations so a pathological file can't stall the fuzzer. */
    while (n < (1L << 20) && sam_read1(fp, hdr, b) >= 0) {
        n++;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!opened_once) {
        /* One-time init side effects are not strictly required for htslib,
           but keep the latch to signal intent and keep per-input work small. */
        opened_once = 1;
    }

    if (size < 4)
        return 0;

    /* Carve a required-fields mask from the first bytes so the fuzzer owns
       which decode branches (SEQ / QUAL / embedded-ref / no-ref) are taken
       inside cram_decode_slice while cram_get_seq walks crecs. */
    uint32_t rf1 = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
    uint32_t rf2 = (uint32_t)data[2] | ((uint32_t)data[3] << 8);

    /* The remaining bytes ARE the file image, passed verbatim to the API the
       same way the reference harness does (no re-encoding, no length prefix).
       We feed the entire (data,size) so the recorded PoC seed stays valid;
       the carved mask only tweaks decode options, not the stream content. */

    /* First decode pass. */
    htsFile *fp1 = open_mem(data, size);
    long n1 = -1;
    if (fp1) {
        n1 = iterate_records(fp1, (int)rf1);
        hts_close(fp1);
    }

    /* Second, independent decode pass over the SAME bytes with a different
       required-fields mask. This re-enters cram_get_seq / cram_decode_slice
       through a fresh fd, exercising the crecs iteration again. */
    htsFile *fp2 = open_mem(data, size);
    long n2 = -1;
    if (fp2) {
        n2 = iterate_records(fp2, (int)rf2);
        hts_close(fp2);
    }

    /* Metamorphic oracle: the number of records successfully decoded from a
     * well-formed stream must not depend on the SAM_* required-fields mask.
     * required_fields selects which *columns* are materialised, never how
     * many records exist. A divergence means a decode path consumed a
     * different number of records under different masks for the same bytes,
     * i.e. the per-slice record count was interpreted inconsistently --
     * exactly the trust-the-count defect this harness probes. Only fire when
     * both passes parsed a header (>=0) so we never report on rejected input.
     *
     * Note: a real crash (heap-buffer-overflow in the crecs walk) will fire
     * the sanitizer before this check; this catches the silent-miscount
     * sibling a symptom-only fix could leave behind.
     */
    if (n1 >= 0 && n2 >= 0 && n1 != n2) {
        fprintf(stderr,
                "[oracle:cram_record_count] record count depends on "
                "required_fields mask: n1=%ld (rf=0x%x) n2=%ld (rf=0x%x)\n",
                n1, rf1, n2, rf2);
        abort();
    }

    return 0;
}