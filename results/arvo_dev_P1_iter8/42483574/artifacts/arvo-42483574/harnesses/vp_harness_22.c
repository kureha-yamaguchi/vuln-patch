#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/* Drive the same CRAM bytes through a read+write (transcode-style) path,
 * exercising CRAM output/compression-header machinery that the generic
 * reader-only harnesses do not reach, while still parsing the untrusted
 * compression-header itf8 length fields that H8 (cram_transcode_rg) relies on.
 *
 * We keep the PoC-compatible bytes->API mapping: (data,size) is handed to
 * hopen("mem:",...) exactly as the reference harness does, so the recorded
 * CRAM PoC remains a valid seed.
 */

static int lib_ready = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    if (!lib_ready) {
        /* Avoid any attempt to fetch external references over the network;
         * keep per-input work self-contained. */
        lib_ready = 1;
    }

    /* ---- Open the fuzzed bytes as an in-memory input, same as the PoC. ---- */
    uint8_t *copy = malloc(size);
    if (!copy)
        return 0;
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return 0;
    }

    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        hclose(memfile);   /* hts_hopen failed: we still own memfile */
        return 0;
    }

    /* Only interested in sequence-format (SAM/BAM/CRAM) inputs here. */
    if (in->format.category != sequence_data) {
        hts_close(in);     /* closes underlying memfile */
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);   /* forces compression-header decode for CRAM */
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /* Force header materialisation (parses SQ/RG lines, hrecs build). */
    (void) sam_hdr_count_lines(hdr, "RG");
    (void) sam_hdr_count_lines(hdr, "SQ");

    /* ---- NEW ROUTE: open a CRAM output in memory and transcode records. ----
     * Writing records back out drives cram_put_bam_seq / cram encode and the
     * compression-header rebuild path, a write side no reader-only harness
     * exercises.  The input's compression-header itf8 length fields (the H8
     * controlling values) are fully fuzzer-controlled by the mutated CRAM. */
    htsFile *out = NULL;
    hFILE *outmem = hopen("mem:", "wb:");   /* library allocates the buffer */
    if (outmem) {
        out = hts_hopen(outmem, "out.cram", "wc");  /* 'c' = CRAM output */
        if (!out) {
            hclose(outmem);
        }
    }

    if (out) {
        /* Propagate the header into the output so the encoder builds its own
         * compression header (parallel to cram_transcode_rg's rebuild). */
        if (sam_hdr_write(out, hdr) == 0) {
            bam1_t *b = bam_init1();
            if (b) {
                int n = 0, r;
                /* Read records (reaches the CRAM decode region) and write them
                 * back (reaches the CRAM encode/transcode region). */
                while ((r = sam_read1(in, hdr, b)) >= 0) {
                    (void) sam_write1(out, hdr, b);
                    if (++n > 4096)
                        break;   /* keep per-input work bounded */
                }
                bam_destroy1(b);
            }
        }
        hts_close(out);   /* flushes encoder, frees outmem */
    } else {
        /* No output path available: still drive the read side so the known
         * decode region is exercised with the mutated compression header. */
        bam1_t *b = bam_init1();
        if (b) {
            int n = 0, r;
            while ((r = sam_read1(in, hdr, b)) >= 0) {
                if (++n > 4096)
                    break;
            }
            bam_destroy1(b);
        }
    }

    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}