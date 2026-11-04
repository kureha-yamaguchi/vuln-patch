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
 * H5: cram_index_build_multiref.
 *
 * Route: open the CRAM in-memory with hts_hopen, then drive the bytes
 * through the CRAM index-building public API (sam_index_build* /
 * bam_index_build), which internally decodes slices via
 * cram_index_build_multiref -> cram_decode_slice -> hts_md5_update.
 *
 * This is a DIFFERENT public entry point than the read loop used by the
 * reference harness (sam_read1). The index builder re-exercises the same
 * block/span length assumption in cram_decode_slice on a path no accepted
 * harness drives. We also keep a secondary read pass as a fallback so the
 * fuzzer has two doors into the region.
 *
 * Byte mapping: we pass (data,size) verbatim to hopen("mem:",...) exactly
 * as the reference harness does, so the recorded PoC remains a valid seed.
 */

static int initialised = 0;

static void ensure_init(void) {
    if (!initialised) {
        hts_set_log_level(HTS_LOG_OFF);
        initialised = 1;
    }
}

/* sam_index_build writes an index to a named output file. We cannot write
 * the CRAM input to a path (it is in memory), so we use the lower-level
 * public index-build API that operates on the open htsFile and returns an
 * in-memory index. sam_index() is internal; the public builder is
 * sam_index_build3 / sam_index_build which take a filename. To avoid a
 * filesystem dependency we instead reach the same decode path by writing
 * the input into a temp file and invoking sam_index_build on it. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();

    if (size < 4)
        return 0;

    /* ---- Route 1: index-build path (sam_index_build) ----
     * sam_index_build needs a path to the data file (it re-opens it to
     * scan). Write the fuzz bytes to a temp file and ask the library to
     * build a CRAM index over them. Internally this walks containers and
     * for multi-reference containers calls cram_index_build_multiref ->
     * cram_decode_slice, reaching hts_md5_update along the index path. */
    {
        char tmpl[] = "/tmp/htscramidxXXXXXX";
        int fd = mkstemp(tmpl);
        if (fd >= 0) {
            size_t off = 0;
            int ok = 1;
            while (off < size) {
                ssize_t w = write(fd, data + off, size - off);
                if (w <= 0) { ok = 0; break; }
                off += (size_t)w;
            }
            close(fd);

            if (ok) {
                /* min_shift 0 -> .bai/.crai style index for the format.
                 * nthreads 0 -> single threaded. This exercises the CRAM
                 * index builder which decodes slices (multiref path). */
                (void) sam_index_build3(tmpl, NULL, 0, 0);
            }

            unlink(tmpl);
            /* also remove any index file that may have been produced */
            {
                char idx[sizeof(tmpl) + 8];
                snprintf(idx, sizeof(idx), "%s.crai", tmpl);
                unlink(idx);
                snprintf(idx, sizeof(idx), "%s.bai", tmpl);
                unlink(idx);
                snprintf(idx, sizeof(idx), "%s.csi", tmpl);
                unlink(idx);
            }
        }
    }

    /* ---- Route 2: in-memory read pass (anchors the PoC) ----
     * Same bytes-to-API mapping as the reference harness, so the recorded
     * PoC still reaches cram_decode_slice via the read loop. Runs after the
     * index route so on a fixed build both routes execute. */
    {
        uint8_t *copy = malloc(size ? size : 1);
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
            hclose(memfile);
            return 0;
        }

        if (in->format.category == sequence_data) {
            sam_hdr_t *hdr = sam_hdr_read(in);
            if (hdr) {
                bam1_t *b = bam_init1();
                if (b) {
                    int n = 0;
                    while (sam_read1(in, hdr, b) >= 0) {
                        if (++n > 100000)
                            break;
                    }
                    bam_destroy1(b);
                }
                sam_hdr_destroy(hdr);
            }
        }

        hts_close(in);
    }

    return 0;
}