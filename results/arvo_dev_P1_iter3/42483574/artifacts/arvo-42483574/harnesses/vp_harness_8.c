#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"

/*
 * H2: cram_decode_slice_thread route.
 *
 * Open the CRAM via hts_hopen, attach a thread pool so that
 * cram_decode_slice_mt dispatches cram_decode_slice_thread on a worker
 * thread (reaching cram_decode_slice -> md5/ref-region read on a
 * separately-reachable path), then drive sam_read1 to completion.
 *
 * We carve a couple of control bytes from the tail of the fuzz input to
 * vary the thread count and the SAM_SEQ required-fields flag (which
 * governs whether the reference is fetched/verified and hence whether the
 * md5/ref-span read happens).  The bulk of the input is passed verbatim to
 * the same API the reference harness uses, so the recorded PoC remains a
 * valid seed.
 */

static void drive_sam(htsFile *in) {
    if (!in)
        return;

    samFile *out = sam_open("/dev/null", "w");
    if (!out)
        return;

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close(out);
        return;
    }

    /* Force header parsing. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    if (sam_hdr_write(out, hdr) != 0) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        return;
    }

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close(out);
        return;
    }

    while (sam_read1(in, hdr, b) >= 0) {
        if (sam_write1(out, hdr, b) < 0)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    /*
     * Carve control bytes from the TAIL so the leading bytes (the CRAM
     * magic + container/slice structure the PoC shapes) remain intact as
     * the payload passed to the API.
     */
    uint8_t ctl = data[size - 1];
    int nthreads = (ctl & 0x07) + 1;          /* 1..8 worker threads */
    int required_fields_seq = (ctl >> 3) & 1; /* toggle SAM_SEQ fetch/verify */

    uint8_t *copy = malloc(size ? size : 1);
    if (copy == NULL)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return 0;
    }

    htsFile *fp = hts_hopen(memfile, "data", "rb");
    if (fp == NULL) {
        if (hclose(memfile) != 0) {
            /* leak of copy intentional on error path */
        }
        return 0;
    }

    if (fp->format.category == sequence_data) {
        /* Attach a thread pool: routes slice decoding through
         * cram_decode_slice_mt -> cram_decode_slice_thread on a worker. */
        hts_set_threads(fp, nthreads);

        /* Steer the required-fields mask to control whether the reference
         * span is fetched/verified (md5/ref-region read).  When set to 0,
         * disable SAM_SEQ; otherwise request the full default set. */
        if (required_fields_seq) {
            hts_set_opt(fp, CRAM_OPT_REQUIRED_FIELDS,
                        SAM_SEQ | SAM_QUAL | SAM_RNAME | SAM_POS | SAM_CIGAR);
        } else {
            hts_set_opt(fp, CRAM_OPT_REQUIRED_FIELDS,
                        SAM_RNAME | SAM_POS);
        }

        /* Ask for MD computation so the md5/ref verification path is
         * exercised where applicable. */
        hts_set_opt(fp, CRAM_OPT_DECODE_MD, 1);

        drive_sam(fp);
    } else if (fp->format.category == variant_data) {
        /* Not our target category; just tear down. */
    }

    hts_close(fp);
    return 0;
}