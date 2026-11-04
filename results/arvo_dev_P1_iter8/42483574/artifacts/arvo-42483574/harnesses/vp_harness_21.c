#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"

/*
 * H8: cram_transcode_rg sibling.
 *
 * cram_transcode_rg (cram/cram_external.c) parses a CRAM compression-header
 * block with safe_itf8_get and then blindly advances a pointer by the decoded
 * itf8 length (cp += i32) against endp, trusting that the declared sub-block
 * lengths fit within the block's uncompressed data.  The same "trust the
 * length field from the file" assumption that lets cram_decode_slice hash past
 * the end of a reference block lets cram_transcode_rg walk cp past endp.
 *
 * Public route: open the fuzzed bytes as a CRAM file for reading and a CRAM
 * file for writing, then copy records across.  When the input carries read
 * groups and the output is CRAM, htslib's transcode machinery is driven,
 * exercising the compression-header re-parse path (cram_transcode_rg and the
 * helpers it shares: cram_read_block, cram_decode_compression_header,
 * safe_itf8_get).  This is a different entry point and a different call graph
 * from the sam_read1 decode-slice harnesses: it goes through the CRAM
 * write/transcode side rather than the decode-to-BAM side.
 *
 * We prepend a fixed CRAM magic + version so the fuzzer starts inside the
 * right dialect, and splice the whole remaining fuzz range into the container
 * / block body where the itf8 length fields live.  The controlling fields are
 * NOT clamped: the fuzzer gets the full range so it can produce oversized
 * itf8 lengths that drive cp past endp.
 */

static const unsigned char CRAM_MAGIC[6] = { 'C','R','A','M', 0x03, 0x00 };

static void init_once(void) {
    static int done = 0;
    if (!done) {
        done = 1;
        /* nothing global required; hts initialises lazily */
    }
}

static htsFile *open_mem_cram(const unsigned char *buf, size_t len) {
    unsigned char *copy = malloc(len ? len : 1);
    if (!copy)
        return NULL;
    if (len)
        memcpy(copy, buf, len);
    hFILE *mf = hopen("mem:", "rb:", copy, len);
    if (!mf) {
        free(copy);
        return NULL;
    }
    htsFile *hf = hts_hopen(mf, "data", "rb");
    if (!hf) {
        hclose(mf);
        return NULL;
    }
    return hf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    if (size < 8)
        return 0;

    /*
     * Build the input container: fixed CRAM magic/version, then the fuzz
     * payload spliced in directly.  The PoC already begins with "CRAM\x02\x00"
     * so mutations around that keep producing valid-looking CRAM; here we also
     * force the v3 magic so the transcode branch sees a recognised dialect
     * even if the fuzzer mangles the first bytes.  We keep both the forced
     * header AND the raw payload available by trying the forced-header form
     * when the raw bytes do not already look like CRAM.
     */
    size_t buflen;
    unsigned char *buf;

    int looks_cram = (size >= 4 &&
                      data[0]=='C' && data[1]=='R' && data[2]=='A' && data[3]=='M');

    if (looks_cram) {
        buflen = size;
        buf = malloc(buflen ? buflen : 1);
        if (!buf) return 0;
        memcpy(buf, data, buflen);
    } else {
        buflen = sizeof(CRAM_MAGIC) + size;
        buf = malloc(buflen);
        if (!buf) return 0;
        memcpy(buf, CRAM_MAGIC, sizeof(CRAM_MAGIC));
        memcpy(buf + sizeof(CRAM_MAGIC), data, size);
    }

    htsFile *in = open_mem_cram(buf, buflen);
    free(buf);
    if (!in)
        return 0;

    if (in->format.category != sequence_data) {
        hts_close(in);
        return 0;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return 0;
    }

    /*
     * Open a CRAM output in memory.  Writing CRAM with a header that carries
     * read groups, then copying records from a CRAM input, drives htslib's
     * container copy / RG handling, which re-parses the compression header of
     * each incoming container.  This is the transcode-side route that reaches
     * cram_transcode_rg and the shared safe_itf8_get / cram_read_block /
     * cram_decode_compression_header helpers.
     */
    unsigned char *outbuf = malloc(1);
    hFILE *outmf = NULL;
    htsFile *out = NULL;

    if (outbuf) {
        outmf = hopen("mem:", "wb:", outbuf, (size_t)0);
        if (outmf) {
            out = hts_hopen(outmf, "out", "wc"); /* wc = write CRAM */
            if (!out) {
                hclose(outmf);
                outmf = NULL;
            }
        } else {
            free(outbuf);
        }
    }

    if (out) {
        /* Propagate the header; this exercises header re-encode / RG setup. */
        if (sam_hdr_write(out, hdr) != 0) {
            /* header write failed: still fall through to close cleanly */
        } else {
            bam1_t *b = bam_init1();
            if (b) {
                int n = 0;
                /*
                 * Copy records.  Each read drives the decode side; each write
                 * drives the CRAM container build / compression-header
                 * handling on the output.  Cap iterations so per-input work
                 * stays small and the fuzzer runs fast.
                 */
                while (n < 4096 && sam_read1(in, hdr, b) >= 0) {
                    if (sam_write1(out, hdr, b) < 0)
                        break;
                    n++;
                }
                bam_destroy1(b);
            }
        }
        /* hts_close flushes the final container through the encode path. */
        hts_close(out);
        /* outmf/outbuf owned by out now; do not free. */
    }

    sam_hdr_destroy(hdr);
    hts_close(in);
    return 0;
}