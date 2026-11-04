/*  hts_open_fuzzer.c -- sibling-bug harness for CRAM slice decode / md5 region.
 *
 *  Root cause under test: cram_decode_slice drives hts_md5_update over a
 *  reference region sized from the slice header span (ref_seq_start/span),
 *  while the backing ref/embedded block may be smaller -> OOB read.
 *
 *  This harness reaches cram_decode_slice via a DIFFERENT caller than the
 *  recorded PoC's view_sam/sam_read1 path: the index-build route
 *  (sam_index_build -> sam_index -> cram_index_build_multiref ->
 *  cram_decode_slice), which is listed as an uncovered route-in.  It also
 *  adds a metamorphic oracle on record counts across two decode passes.
 */

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <config.h>

#include "htslib/hfile.h"
#include "htslib/hts.h"
#include "htslib/sam.h"
#include "htslib/vcf.h"

static htsFile *open_mem(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy)
        return NULL;
    if (size)
        memcpy(copy, data, size);
    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return NULL;
    }
    htsFile *hf = hts_hopen(memfile, "data", "rb");
    if (!hf) {
        hclose(memfile); /* takes ownership of memfile; copy freed by hopen path */
        return NULL;
    }
    return hf;
}

/* Count records by fully decoding a file: reaches the same cram_decode_slice /
 * cram_get_seq / hts_md5_update region as the original crash, but we use the
 * returned count in an oracle rather than as the only purpose. */
static long count_records(const uint8_t *data, size_t size, int *ok) {
    *ok = 0;
    htsFile *in = open_mem(data, size);
    if (!in)
        return -1;
    if (in->format.category != sequence_data) {
        hts_close(in);
        return -1;
    }
    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return -1;
    }
    bam1_t *b = bam_init1();
    if (!b) {
        sam_hdr_destroy(hdr);
        hts_close(in);
        return -1;
    }
    long n = 0;
    int r;
    while ((r = sam_read1(in, hdr, b)) >= 0) {
        n++;
        if (n > 1000000) break; /* safety bound */
    }
    *ok = (r == -1); /* clean EOF vs error */
    bam_destroy1(b);
    sam_hdr_destroy(hdr);
    hts_close(in);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* ---- EXPLORE BEFORE ANCHOR ----
     * First drive the SAME bytes through the index-build entry point.
     * For CRAM this walks sam_index -> cram_index_build_multiref ->
     * cram_decode_slice, a route-in caller of the crash frame that no
     * existing harness reaches.  We must write to a real path for the
     * index; use a temp file fed from the in-memory CRAM.
     */
    {
        htsFile *probe = open_mem(data, size);
        if (probe) {
            if (probe->format.category == sequence_data &&
                probe->format.format == cram) {
                /* Materialise the bytes to a temp file so sam_index_build,
                 * which needs a seekable backing + sibling .crai path, can
                 * run through cram_index_build_multiref -> cram_decode_slice. */
                char tmpl[] = "/tmp/htsfuzzXXXXXX";
                int fd = mkstemp(tmpl);
                if (fd >= 0) {
                    size_t off = 0;
                    while (off < size) {
                        ssize_t w = write(fd, data + off, size - off);
                        if (w <= 0) break;
                        off += (size_t)w;
                    }
                    close(fd);
                    if (off == size) {
                        htsFile *fidx = hts_open(tmpl, "rb");
                        if (fidx && fidx->format.format == cram) {
                            /* This can reach cram_index_build_multiref ->
                             * cram_decode_slice -> hts_md5_update on a
                             * DIFFERENT stack than the PoC's read path. */
                            (void) sam_index_build2(tmpl, NULL, 0);
                        }
                        if (fidx)
                            hts_close(fidx);
                    }
                    unlink(tmpl);
                    /* also remove any .crai that may have been produced */
                    char crai[sizeof(tmpl) + 8];
                    snprintf(crai, sizeof(crai), "%s.crai", tmpl);
                    unlink(crai);
                }
            }
            hts_close(probe);
        }
    }

    /* ---- ANCHOR + METAMORPHIC ORACLE ----
     * Decode the same file twice through the full read path.  Any correct
     * decoder is deterministic: two independent passes over identical bytes
     * must yield the same record count AND the same terminal status.  A
     * divergence indicates state leaking across cram_fd lifetimes or a
     * nondeterministic OOB read in the md5/reference region -- a fault no
     * sanitizer flags unless the bad byte happens to be unmapped.
     */
    int ok1 = 0, ok2 = 0;
    long n1 = count_records(data, size, &ok1);
    long n2 = count_records(data, size, &ok2);

    if (n1 >= 0 && n2 >= 0) {
        if (n1 != n2) {
            fprintf(stderr,
                    "[oracle:cram_decode_determinism] record count differs "
                    "between identical decode passes: %ld vs %ld\n", n1, n2);
            abort();
        }
        if (ok1 != ok2) {
            fprintf(stderr,
                    "[oracle:cram_decode_eofstatus] terminal status differs "
                    "between identical decode passes: %d vs %d (n=%ld)\n",
                    ok1, ok2, n1);
            abort();
        }
    }

    return 0;
}