#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// Oracle: the number of MakerNote entries recovered from a fixed byte stream
// must not depend on how that stream was delivered to the parser. The root
// cause here is exif_mnote_data_apple_load (and the shared loader path) trusting
// d->offset + 6 and tcount against buf_size with a check that overflows; if the
// bounds logic is unsound, the chunk boundaries of the streaming loader can
// change how far the entry loop walks before it reads off the end, so the two
// deliveries disagree. Any correct implementation makes them agree.

static int mnote_entry_count_from_loader_chunked(const uint8_t *data, size_t size,
                                                 unsigned int chunk) {
    ExifLoader *ld = exif_loader_new();
    if (!ld) return -1;
    size_t off = 0;
    while (off < size) {
        unsigned int n = (unsigned int)(size - off);
        if (chunk && n > chunk) n = chunk;
        // exif_loader_write takes a non-const buffer; copy the slice.
        unsigned char *tmp = (unsigned char *)malloc(n ? n : 1);
        if (!tmp) { exif_loader_unref(ld); return -1; }
        memcpy(tmp, data + off, n);
        unsigned char cont = exif_loader_write(ld, tmp, n);
        free(tmp);
        off += n;
        if (!cont) break;
    }
    ExifData *ed = exif_loader_get_data(ld);   // -> exif_data_load_data -> interpret_maker_note
    exif_loader_unref(ld);

    int count = -1;
    if (ed) {
        ExifMnoteData *mn = exif_data_get_mnote_data(ed);
        if (mn) count = exif_mnote_data_count(mn);
        else count = -2; // no mnote recovered
        exif_data_unref(ed);
    }
    return count;
}

static int mnote_entry_count_from_single(const uint8_t *data, size_t size) {
    ExifData *ed = exif_data_new_from_data(data, size);
    int count = -1;
    if (ed) {
        ExifMnoteData *mn = exif_data_get_mnote_data(ed);
        if (mn) count = exif_mnote_data_count(mn);
        else count = -2;
        exif_data_unref(ed);
    }
    return count;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    if (size < 1) return 0;

    // Carve a chunk size for the streaming state machine from the first byte,
    // giving the fuzzer full control over how the PoC-shaped stream is split.
    // The remaining bytes are passed VERBATIM to the loader (same byte-to-API
    // mapping as the reference harness: raw buffer, no length prefix, no
    // re-encoding), so the recorded PoC remains a valid trigger seed.
    unsigned int chunk = (unsigned int)data[0];
    if (chunk == 0) chunk = 13; // small, forces b[] buffer refills across writes

    const uint8_t *payload = data + 1;
    size_t plen = size - 1;
    if (plen == 0) return 0;

    // Route 1 (NEW): chunked streaming loader path.
    int chunked = mnote_entry_count_from_loader_chunked(payload, plen, chunk);

    // Route 2: single-shot delivery of the identical bytes.
    int single = mnote_entry_count_from_single(payload, plen);

    // Oracle: both delivery routes must recover the same MakerNote entry count.
    // A disagreement means the entry walk in the Apple (or sibling) loader
    // depends on buffer framing rather than on validated bounds -- exactly the
    // unchecked offset/tcount-vs-buf_size assumption this set targets.
    // Only assert when both routes actually produced an mnote (>=0); -2/-1 mean
    // the library legitimately rejected one path, which is not a violation.
    if (chunked >= 0 && single >= 0 && chunked != single) {
        fprintf(stderr,
                "[oracle:mnote-count-framing] chunked=%d single=%d chunk=%u\n",
                chunked, single, chunk);
        std::abort();
    }

    return 0;
}