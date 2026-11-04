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
 * Route: same bytes -> hopen("mem:") -> hts_hopen, as the reference harness,
 * but a thread pool is attached with hts_set_threads() before the header is
 * read. For CRAM this makes cram_decode_slice_mt dispatch the slice to a
 * worker, so cram_decode_slice is entered through cram_decode_slice_thread.
 * When that returns cleanly (fixed build), the same bytes are written to a
 * temp file and indexed with sam_index_build3(). That drives
 * cram_index_build -> cram_index_build_multiref -> cram_decode_slice, a
 * second route into the slice decoder and its MD5 check.
 */

static void drive_threaded(const uint8_t *data, size_t size) {
    uint8_t *copy = malloc(size ? size : 1);
    if (!copy) abort();
    memcpy(copy, data, size);

    hFILE *memfile = hopen("mem:", "rb:", copy, size);
    if (!memfile) {
        free(copy);
        return;
    }
    htsFile *in = hts_hopen(memfile, "data", "rb");
    if (!in) {
        if (hclose(memfile) != 0) abort();
        return;
    }
    if (in->format.category != sequence_data) {
        hts_close(in);
        return;
    }

    /* New route: multi-threaded decode. */
    if (hts_set_threads(in, 2) < 0) {
        hts_close(in);
        return;
    }

    sam_hdr_t *hdr = sam_hdr_read(in);
    if (!hdr) {
        hts_close(in);
        return;
    }
    (void) sam_hdr_count_lines(hdr, "SQ");

    samFile *out = sam_open("/dev/null", "w");
    if (!out) abort();
    if (sam_hdr_write(out, hdr) == 0) {
        bam1_t *b = bam_init1();
        if (b) {
            int n = 0;
            while (sam_read1(in, hdr, b) >= 0) {
                if (sam_write1(out, hdr, b) < 0) break;
                if (++n > 100000) break;
            }
            bam_destroy1(b);
        }
    }
    sam_hdr_destroy(hdr);
    hts_close(out);
    hts_close(in);
}

static void drive_index(const uint8_t *data, size_t size) {
    char path[] = "/tmp/hts_idx_fuzz_XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) return;
    size_t off = 0;
    while (off < size) {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0) break;
        off += (size_t) w;
    }
    close(fd);
    if (off != size) {
        unlink(path);
        return;
    }

    char idx[sizeof(path) + 16];
    snprintf(idx, sizeof(idx), "%s.idx", path);

    /* New route: index building decodes multi-ref CRAM slices. */
    (void) sam_index_build3(path, idx, 0, 0);

    unlink(idx);
    unlink(path);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    hts_set_log_level(HTS_LOG_OFF);
    drive_threaded(data, size);
    drive_index(data, size);
    return 0;
}