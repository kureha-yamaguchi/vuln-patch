/*  CRAM embedded-reference sibling harness for the cram_decode_slice
    hts_md5_update heap-buffer-overflow (ARVO corpus, H2).

    Root cause: cram_decode_slice trusts the slice header's
    ref_seq_start/ref_seq_span and the embedded reference block's
    uncomp_size; when ref_base_id >= 0 the embed_ref branch sets
        s->ref_end = ref_seq_start + ref_seq_span - 1
    and only checks (ref_end - ref_start > b->uncomp_size), an off-by-one /
    signedness-prone bound.  A mismatched span lets hts_md5_update over-read
    the embedded reference block.

    This harness keeps the reference target's bytes->API mapping intact
    (hopen "mem:" -> hts_hopen -> sam_read1 loop) so the recorded CRAM PoC
    remains a valid seed, but it biases the fuzz input toward the embedded
    reference dialect: when the carved input looks like a CRAM stream we keep
    the magic/version bytes fixed and splice the fuzzer-owned bytes into the
    body, so mutations explore slice-header span fields and embedded ref
    block sizes directly.  We do NOT clamp those fields to safe values.  */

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

/* CRAM magic "CRAM" + major/minor version.  We fix these so the library
   enters the CRAM parser and, in particular, the v2/v3 slice decode path
   that contains the embedded-reference branch.  The remaining bytes are
   owned by the fuzzer and carry the container / slice-header / embedded
   reference block contents that H2 depends on. */
static const uint8_t CRAM_MAGIC[6] = { 'C', 'R', 'A', 'M', 0x03, 0x00 };

static void drive_sam(htsFile *in) {
    if (!in)
        return;

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (hdr == NULL)
        return;

    /* Force header parsing, mirroring the reference target. */
    (void) sam_hdr_count_lines(hdr, "SQ");

    bam1_t *b = bam_init1();
    if (b == NULL) {
        sam_hdr_destroy(hdr);
        return;
    }

    /* Pull every record: this walks cram_get_bam_seq -> cram_get_seq ->
       cram_next_slice -> cram_decode_slice_mt -> cram_decode_slice, which
       is where the embedded-reference md5 over-read lives.  Looping drives
       subsequent slices/containers through the same length-trusting code. */
    int n = 0;
    while (sam_read1(in, hdr, b) >= 0) {
        if (++n > 100000)
            break;
    }

    bam_destroy1(b);
    sam_hdr_destroy(hdr);
}

static void run_one(const uint8_t *buf, size_t len) {
    uint8_t *copy = malloc(len ? len : 1);
    if (copy == NULL)
        return;
    if (len)
        memcpy(copy, buf, len);

    /* hopen does not take ownership of `copy`; hts_hopen does on success. */
    hFILE *memfile = hopen("mem:", "rb:", copy, len);
    if (memfile == NULL) {
        free(copy);
        return;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        hclose(memfile);
        return;
    }

    if (ht_file->format.category == sequence_data)
        drive_sam(ht_file);

    hts_close(ht_file);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Anchor: if the input already begins with the CRAM magic (the recorded
       PoC does), pass it through verbatim so the seed reaches the decoder
       unmodified.  This preserves the exact bytes->API mapping. */
    if (size >= sizeof(CRAM_MAGIC) &&
        memcmp(data, CRAM_MAGIC, 4) == 0) {
        run_one(data, size);
        return 0;
    }

    /* Explore: the mutation does not currently look like a CRAM stream.
       Build a CRAM container in-the-harness by prepending the fixed
       magic/version and letting the fuzzer own the body bytes.  This starts
       the fuzzer inside the CRAM dialect instead of forcing it to rediscover
       the 6-byte prefix, so its energy goes into the slice-header span and
       embedded-reference block fields that the H2 branch trusts. */
    size_t out_len = sizeof(CRAM_MAGIC) + size;
    uint8_t *out = malloc(out_len);
    if (out == NULL) {
        /* Fall back to feeding the raw bytes rather than aborting. */
        run_one(data, size);
        return 0;
    }
    memcpy(out, CRAM_MAGIC, sizeof(CRAM_MAGIC));
    memcpy(out + sizeof(CRAM_MAGIC), data, size);

    run_one(out, out_len);

    free(out);
    return 0;
}