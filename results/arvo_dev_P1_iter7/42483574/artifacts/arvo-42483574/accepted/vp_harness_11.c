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
 * H7: drive the recorded CRAM PoC through the INDEX-BUILD public API
 * (sam_index_build) instead of the sequential sam_read1 view path.
 *
 *   sam_index_build -> sam_index (internal) -> cram_index ... ->
 *   cram_index_slice -> cram_index_build_multiref -> cram_decode_slice
 *
 * This reaches cram_decode_slice (and thus hts_md5_update over the embedded
 * reference / external RAW block with inflated uncomp_size) along a route no
 * accepted harness takes, for a multiref slice (ref_seq_id == -2).
 *
 * The byte-to-API mapping for the PoC is kept identical to the reference
 * harness: raw (data,size) are handed to hopen("mem:") + hts_hopen with no
 * length prefix, no consumed bytes, no re-encoding.
 */

static int write_mem_to_tmp(const uint8_t *data, size_t size, char *path_out) {
    /* sam_index_build needs a path it can reopen; stage the in-memory bytes
       into a tmp file verbatim so the exact PoC bytes drive the CRAM parser. */
    char tmpl[] = "/tmp/cramidx_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
        return -1;
    size_t off = 0;
    while (off < size) {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0) {
            close(fd);
            unlink(tmpl);
            return -1;
        }
        off += (size_t)w;
    }
    close(fd);
    strcpy(path_out, tmpl);
    return 0;
}

static void route_index_build(const uint8_t *data, size_t size) {
    char path[64];
    if (write_mem_to_tmp(data, size, path) != 0)
        return;

    /* Open the staged CRAM file through the normal public API, exactly the
       dialect the PoC was shaped for. */
    htsFile *fp = hts_open(path, "rb");
    if (!fp) {
        unlink(path);
        return;
    }

    if (fp->format.category == sequence_data && fp->format.format == cram) {
        /* Drive the index builder: this walks every container/slice via
           cram_index -> cram_index_slice; for a multiref slice this dispatches
           to cram_index_build_multiref which calls cram_decode_slice over the
           untrusted block sizes.  This is the new route into the region. */
        (void) sam_index_build(path, 0);
    }

    hts_close(fp);
    unlink(path);

    /* Clean up index artefacts the builder may have emitted alongside. */
    char idxpath[80];
    snprintf(idxpath, sizeof(idxpath), "%s.crai", path);
    unlink(idxpath);
    snprintf(idxpath, sizeof(idxpath), "%s.bai", path);
    unlink(idxpath);
    snprintf(idxpath, sizeof(idxpath), "%s.csi", path);
    unlink(idxpath);
}

/* Preserve the reference harness's exact byte-to-API mapping as the anchor,
   so the recorded PoC is still a valid seed that reaches cram_decode_slice. */
static void route_view_sam(const uint8_t *data, size_t size) {
    hFILE *memfile;
    uint8_t *copy = malloc(size ? size : 1);
    if (copy == NULL)
        return;
    memcpy(copy, data, size);

    memfile = hopen("mem:", "rb:", copy, size);
    if (memfile == NULL) {
        free(copy);
        return;
    }

    htsFile *ht_file = hts_hopen(memfile, "data", "rb");
    if (ht_file == NULL) {
        hclose(memfile);
        return;
    }

    if (ht_file->format.category == sequence_data) {
        samFile *out = sam_open("/dev/null", "w");
        if (out) {
            sam_hdr_t *hdr = sam_hdr_read(ht_file);
            if (hdr) {
                (void) sam_hdr_count_lines(hdr, "SQ");
                bam1_t *b = bam_init1();
                if (b) {
                    while (sam_read1(ht_file, hdr, b) >= 0) {
                        /* consume */
                    }
                    bam_destroy1(b);
                }
                sam_hdr_destroy(hdr);
            }
            hts_close(out);
        }
    }

    hts_close(ht_file);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* New route first: drive the same bytes through the index-build path so
       that on the FIXED build (where the sequential crash is gone) the fuzzer
       explores cram_index_build_multiref -> cram_decode_slice for multiref
       slices with inflated block sizes. */
    route_index_build(data, size);

    /* Anchor: keep the reference harness mapping so the PoC still reaches the
       crashing sequential decode path verbatim. */
    route_view_sam(data, size);

    return 0;
}