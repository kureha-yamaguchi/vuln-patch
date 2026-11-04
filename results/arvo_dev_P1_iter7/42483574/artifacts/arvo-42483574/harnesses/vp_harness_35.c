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
 * Harness H5-adapted: open a NEW route into the CRAM slice-decode region.
 *
 * The reference harness drives (data,size) through hts_hopen + sam_read1 with
 * the library's DEFAULT decode options.  Here we keep that exact byte-to-API
 * mapping (the whole buffer handed to hopen("mem:",...) verbatim, no prefix
 * consumed, no re-encoding) so the recorded PoC still reaches
 * cram_decode_slice / hts_md5_update.
 *
 * The NEW thing: before reading records we drive the same CRAM stream through
 * CRAM decode-option setters that no accepted harness exercises
 * (CRAM_OPT_REQUIRED_FIELDS, CRAM_OPT_DECODE_MD, CRAM_OPT_SEQS_PER_SLICE,
 *  CRAM_OPT_IGNORE_MD5).  required_fields in particular feeds the
 *  `if (fd->required_fields & SAM_SEQ)` branch in cram_decode_slice that
 *  selects whether the (untrusted) embedded/external reference buffer is
 *  consulted and md5-hashed over ref_seq_span bytes -- the exact root-cause
 *  path, reached under a configuration the single-threaded fix may not cover.
 *
 * The option values are carved from the first fuzz bytes and given to
 * libFuzzer unclamped, so mutation explores the configuration space rather
 * than only re-finding the default-config crash.
 */

static void run_cram_view(htsFile *in, int required_fields,
                          int decode_md, int ignore_md5) {
    if (!in)
        return;

    /* Apply CRAM decode options that the accepted harness set does not use.
     * These are no-ops / harmless for non-CRAM formats (hts_set_opt only
     * forwards CRAM_OPT_* into the cram_fd when the file is CRAM). */
    if (in->format.format == cram) {
        hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS, required_fields);
        hts_set_opt(in, CRAM_OPT_DECODE_MD, decode_md);
        hts_set_opt(in, CRAM_OPT_IGNORE_MD5, ignore_md5);
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL)
        return;

    /* Force header parsing like the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        return;
    }

    /* Same decode loop as the reference harness -> cram_get_bam_seq ->
     * cram_get_seq -> cram_next_slice -> cram_decode_slice_mt ->
     * cram_decode_slice -> hts_md5_update. */
    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Carve option controls from the first few bytes, but DO NOT consume them
     * from the stream handed to the API: the reference harness passes the whole
     * buffer verbatim, so we must too for the PoC to remain valid.  We peek,
     * we do not strip. */
    int required_fields = 0xffffffff; /* default-ish: all fields */
    int decode_md = 0;
    int ignore_md5 = 0;

    if (size >= 3) {
        /* Let libFuzzer drive the configuration space, unclamped. */
        required_fields = (int)data[0] | ((int)data[1] << 8);
        decode_md  = (data[2] & 1);
        ignore_md5 = (data[2] & 2) ? 1 : 0;
    }

    /* --- exact byte-to-API mapping of the reference harness --- */
    uint8_t *copy = malloc(size ? size : 1);
    if (copy == NULL)
        return 0;
    if (size)
        memcpy(copy, data, size);

    /* hopen does not take ownership of `copy`. */
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return 0;
    }

    /* hts_hopen DOES take ownership of memfile on success. */
    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        hclose(memfile);
        free(copy);
        return 0;
    }

    switch (ht_file->format.category) {
        case sequence_data:
            run_cram_view(ht_file, required_fields, decode_md, ignore_md5);
            break;
        default:
            break;
    }

    hts_close(ht_file);
    free(copy);
    return 0;
}