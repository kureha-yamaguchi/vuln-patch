/*  Sibling-bug harness for ARVO CRAM heap-buffer-overflow (H2: cram_read_block).
 *
 *  Root cause: cram_read_block allocates comp_size bytes for a RAW (method 0)
 *  block but stores a separately-read, file-controlled uncomp_size without
 *  validating uncomp_size == comp_size.  Every downstream consumer treats
 *  uncomp_size as the real length of b->data, over-reading past the real
 *  comp_size allocation.
 *
 *  This harness drives the public htslib read path (hts_hopen -> sam_hdr_read
 *  -> sam_read1 -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice ->
 *  cram_read_slice -> cram_read_block -> cram_decode_slice -> hts_md5_update)
 *  exactly like the reference fuzzer, keeping the PoC's bytes-to-API mapping
 *  (raw (data,size) handed to an in-memory hFILE, no re-encoding), so the
 *  recorded 342-byte PoC remains a valid seed.
 *
 *  To start the fuzzer "inside the right dialect" we prepend the fixed CRAM
 *  magic + v2 file-definition bytes when the fuzz input does not already
 *  begin with them, so mutations keep producing valid CRAM containers whose
 *  RAW block headers (method byte, comp_size, uncomp_size ITF8 fields) the
 *  fuzzer owns.  We never clamp those fields -- the whole point is to let
 *  uncomp_size overstate comp_size so cram_read_block's stored size is
 *  trusted downstream.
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

/* CRAM magic + file-definition for major version 2, minor 0.
 * Layout: "CRAM" (4) + major (1) + minor (1) + 20-byte file id = 26 bytes.
 * This matches the PoC prefix: 43 52 41 4d 02 00 20 ...  */
static const uint8_t cram_v2_def[26] = {
    'C','R','A','M', 0x02, 0x00,
    0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,
    0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20,0x20
};

static void hts_close_or_ignore(htsFile *file) {
    /* Never abort on close in the harness: a close failure on a malformed
     * file is not the bug we are hunting. */
    (void) hts_close(file);
}

/* Drive the CRAM/SAM read path to completion so the slice decode (and the
 * embedded-reference md5 update over a RAW block sized by the untrusted
 * uncomp_size) is exercised. */
static void view_sam(htsFile *in) {
    if (!in)
        return;

    samFile *out = sam_open("/dev/null", "w");
    if (!out)
        return;

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL) {
        hts_close_or_ignore(out);
        return;
    }

    /* Force header parsing, matching the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        hts_close_or_ignore(out);
        return;
    }

    /* Read records.  This is the path:
     *   sam_read1 -> cram_get_bam_seq -> cram_get_seq -> cram_next_slice
     *   -> cram_read_slice -> cram_read_block (H2 alloc site)
     *   -> cram_decode_slice -> hts_md5_update
     * Cap iterations to keep per-input work bounded. */
    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        (void) sam_write1(out, hdr, b);
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close_or_ignore(out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Build the in-memory input.  We anchor on the CRAM v2 file definition:
     * if the fuzz input already starts with a CRAM magic we pass it through
     * verbatim (so the exact recorded PoC is replayed unchanged); otherwise
     * we splice the fixed v2 definition in front so mutations stay inside the
     * CRAM v2 dialect and the fuzzer owns the block-header size fields that
     * matter (method byte + comp_size/uncomp_size ITF8). */
    int have_magic = (size >= 4 &&
                      data[0] == 'C' && data[1] == 'R' &&
                      data[2] == 'A' && data[3] == 'M');

    size_t total;
    uint8_t *copy;

    if (have_magic) {
        total = size;
        copy = malloc(total ? total : 1);
        if (!copy)
            return 0;
        if (size)
            memcpy(copy, data, size);
    } else {
        total = sizeof(cram_v2_def) + size;
        copy = malloc(total);
        if (!copy)
            return 0;
        memcpy(copy, cram_v2_def, sizeof(cram_v2_def));
        if (size)
            memcpy(copy + sizeof(cram_v2_def), data, size);
    }

    /* hopen does not take ownership of `copy`, but hts_hopen does. */
    hFILE *memfile = hopen("mem:", "rb:", copy, total);
    if (memfile == NULL) {
        free(copy);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        (void) hclose(memfile);
        return 0;
    }

    switch (ht_file->format.category) {
        case sequence_data:
            view_sam(ht_file);
            break;
        default:
            break;
    }

    hts_close_or_ignore(ht_file);
    return 0;
}