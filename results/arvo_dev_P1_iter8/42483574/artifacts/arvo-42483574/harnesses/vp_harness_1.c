/*  test/fuzz/hts_open_fuzzer.c -- H2 variant harness for the CRAM
    reference-span MD5 overflow (cram_decode_slice / hts_md5_update).

    Root cause: cram_decode_slice hashes a reference region whose length
    comes from the slice header (ref_seq_start/ref_seq_span) without
    bounding it against the actual reference bytes that back it.  H2 drives
    the external/absent-reference branch (ref_base_id<0, no embedded REF,
    c->comp_hdr->no_ref==0) so cram_get_ref supplies a possibly-short (or
    NULL) buffer while the declared span is still hashed.

    We follow the reference harness's byte->API mapping verbatim: the fuzz
    bytes are handed to hopen("mem:")/hts_hopen as a CRAM stream, and we
    drive sam_read1() in a loop exactly as view_sam does.  This keeps the
    recorded PoC a valid seed.  The library itself parses the CRAM
    container/slice headers (ref_seq_start / ref_seq_span / ref_base_id /
    ref_seq_id) out of the stream, so fuzzer mutations of those header
    bytes directly control the fields named in the root cause.  We do NOT
    re-encode or clamp them.  */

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

/* CRAM magic that makes hts_hopen pick the cram format decoder.  Emitting
   this prefix ourselves starts the fuzzer inside the CRAM dialect even if a
   mutation damaged the PoC's own magic, so more inputs reach the slice
   decode path. */
static const uint8_t CRAM_MAGIC[6] = { 'C','R','A','M', 0x02, 0x00 };

static void drive_sam(htsFile *in) {
    if (!in)
        return;

    /* Force SAM_SEQ (and friends) to be required so the external-reference
       branch of cram_decode_slice actually calls cram_get_ref and then
       hashes the declared span -- this is the H2 route. */
    hts_set_opt(in, CRAM_OPT_REQUIRED_FIELDS,
                SAM_FLAG | SAM_RNAME | SAM_POS | SAM_SEQ | SAM_QUAL);

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL)
        return;

    /* Force header/hrecs parsing, mirroring the reference harness. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        return;
    }

    /* Decode every record: this walks cram_get_bam_seq -> cram_get_seq ->
       cram_next_slice -> cram_decode_slice_mt -> cram_decode_slice, which
       performs the unbounded MD5 over the reference span. */
    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Build the input buffer.  We keep the exact bytes-to-API mapping of the
       reference harness (raw stream straight into hopen("mem:")), but if the
       mutated input has lost its CRAM magic we splice the magic back on so
       the fuzzer keeps exercising the CRAM slice decoder (the H2 region)
       rather than wandering off into SAM/BAM/VCF detection. */
    const uint8_t *stream = data;
    size_t stream_len = size;
    uint8_t *built = NULL;

    int has_magic = (size >= sizeof(CRAM_MAGIC) &&
                     memcmp(data, CRAM_MAGIC, 4) == 0);

    if (!has_magic) {
        built = malloc(sizeof(CRAM_MAGIC) + size);
        if (!built)
            return 0;
        memcpy(built, CRAM_MAGIC, sizeof(CRAM_MAGIC));
        if (size)
            memcpy(built + sizeof(CRAM_MAGIC), data, size);
        stream = built;
        stream_len = sizeof(CRAM_MAGIC) + size;
    }

    /* hopen does not take ownership of the buffer; hts_hopen (on success)
       takes ownership of the hFILE. */
    uint8_t *copy = malloc(stream_len ? stream_len : 1);
    if (copy == NULL) {
        free(built);
        return 0;
    }
    if (stream_len)
        memcpy(copy, stream, stream_len);

    hFILE *memfile = hopen("mem:", "rb:", copy, stream_len);
    if (memfile == NULL) {
        free(copy);
        free(built);
        return 0;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        hclose(memfile);
        free(built);
        return 0;
    }

    /* Only drive the sequence path; that is where the CRAM slice decode and
       the MD5 reference hashing live. */
    if (ht_file->format.category == sequence_data)
        drive_sam(ht_file);

    hts_close(ht_file);
    free(built);
    return 0;
}