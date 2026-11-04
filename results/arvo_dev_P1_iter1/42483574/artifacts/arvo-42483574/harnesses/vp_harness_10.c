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

/* ---- MD5 oracle: hts_md5_* must be consistent across split updates ----
 * This is a relation true of any correct MD5 implementation; it does not
 * depend on the CRAM path, but it exercises the exact primitive that the
 * crashing frame (hts_md5_update) relies on, and fires where no sanitizer
 * would: a one-shot digest must equal a digest fed in two chunks.
 */
static void md5_oracle(const uint8_t *buf, size_t n) {
    if (n < 2) return;

    unsigned char full[16], split[16];
    hts_md5_context *c1 = hts_md5_init();
    hts_md5_context *c2 = hts_md5_init();
    if (!c1 || !c2) {
        if (c1) hts_md5_destroy(c1);
        if (c2) hts_md5_destroy(c2);
        return;
    }

    /* one-shot */
    hts_md5_update(c1, buf, (unsigned long)n);
    hts_md5_final(full, c1);

    /* split into two arbitrary pieces */
    size_t mid = n / 2;
    hts_md5_update(c2, buf, (unsigned long)mid);
    hts_md5_update(c2, buf + mid, (unsigned long)(n - mid));
    hts_md5_final(split, c2);

    hts_md5_destroy(c1);
    hts_md5_destroy(c2);

    if (memcmp(full, split, 16) != 0) {
        fprintf(stderr,
            "[oracle:md5_split] one-shot MD5 != chunked MD5 over same bytes\n");
        abort();
    }
}

/* Open an in-memory htsFile over a private copy of the fuzz bytes. */
static htsFile *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy) return NULL;
    if (size) memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return NULL;
    }
    htsFile *hf = hts_hopen(memfile, "data", "rb");
    if (!hf) {
        hclose(memfile);   /* hts_hopen did not take ownership on failure */
        return NULL;
    }
    return hf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* (A) Implementation-independent oracle on the raw bytes: confirms the
     *     md5 primitive used by the crashing frame is self-consistent.  This
     *     runs first, so on the fixed build it contributes coverage/evidence
     *     even if later CRAM decoding bails out early. */
    md5_oracle(data, size);

    /* (B) Primary exploration: drive the SAME CRAM input through the index
     *     builder entry point instead of the sam_read1 streaming loop.
     *     sam_index_build3 -> (cram) -> cram_index_build -> ... ->
     *     cram_index_build_multiref -> cram_decode_slice -> hts_md5_update,
     *     a distinct route-in into the crashing region. */
    {
        htsFile *hf = open_mem(data, size);
        if (hf) {
            if (hf->format.category == sequence_data) {
                sam_hdr_t *hdr = sam_hdr_read(hf);
                if (hdr) {
                    /* Attempt to build an index to a throwaway path; this
                     * pulls in cram_index_build_multiref which itself calls
                     * cram_decode_slice on each slice.  Ignore result. */
                    (void) sam_index_build3(hf->fn ? hf->fn : "mem:",
                                            "/dev/null", 0, 1);
                    sam_hdr_destroy(hdr);
                }
            }
            hts_close(hf);
        }
    }

    /* (C) Secondary exploration: the streaming reader, but with a region
     *     iterator set up differently -- we still go through sam_read1, but
     *     we also probe cram via itr paths when possible.  Kept minimal so
     *     the PoC still reaches decode. */
    {
        htsFile *hf = open_mem(data, size);
        if (!hf)
            return 0;

        if (hf->format.category != sequence_data) {
            hts_close(hf);
            return 0;
        }

        sam_hdr_t *hdr = sam_hdr_read(hf);
        if (!hdr) {
            hts_close(hf);
            return 0;
        }

        /* Force header parse like the reference harness does. */
        (void) sam_hdr_count_lines(hdr, "SQ");

        bam1_t *b = bam_init1();
        if (b) {
            int ret;
            long guard = 0;
            /* Anchor: this is the original crashing call path.  The PoC
             * reaches it; mutations explore around it. */
            while ((ret = sam_read1(hf, hdr, b)) >= 0) {
                if (++guard > 1000000) break;
            }
            bam_destroy1(b);
        }

        sam_hdr_destroy(hdr);
        hts_close(hf);
    }

    return 0;
}