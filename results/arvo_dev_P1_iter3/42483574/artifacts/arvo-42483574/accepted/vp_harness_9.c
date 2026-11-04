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
 * H2: cram_decode_slice_thread route.
 *
 * Open a CRAM stream from the fuzz bytes exactly as the reference harness
 * does (hopen "mem:" + hts_hopen), but before reading records attach a
 * thread pool so cram_decode_slice_mt dispatches cram_decode_slice_thread
 * on a worker thread.  This drives the same untrusted slice-header
 * ref_seq_start/ref_seq_span/ref_base_id fields through the separately
 * reachable multi-threaded decode path and into hts_md5_update.
 */

static void view_sam_mt(htsFile *in) {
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
    hFILE *memfile;

    /* Same byte-to-API mapping as the reference harness: whole buffer,
       no prefix consumed, no re-encoding. */
    uint8_t *copy = malloc(size ? size : 1);
    if (copy == NULL)
        return 0;
    if (size)
        memcpy(copy, data, size);

    memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        if (hclose(memfile) != 0) {
            /* nothing */
        }
        return 0;
    }

    if (ht_file->format.category == sequence_data) {
        /* NEW ROUTE: attach a thread pool so CRAM slice decoding is
           dispatched to cram_decode_slice_thread on a worker.  This is a
           real route taken before any record is read, so on a fixed build
           the whole harness runs against the multi-threaded decode path. */
        (void) hts_set_threads(ht_file, 2);

        view_sam_mt(ht_file);
    } else if (ht_file->format.category == variant_data) {
        /* Not our target; just drain minimally so hts_close is clean. */
        bcf_hdr_t *vhdr = bcf_hdr_read(ht_file);
        if (vhdr)
            bcf_hdr_destroy(vhdr);
    }

    hts_close(ht_file);
    return 0;
}