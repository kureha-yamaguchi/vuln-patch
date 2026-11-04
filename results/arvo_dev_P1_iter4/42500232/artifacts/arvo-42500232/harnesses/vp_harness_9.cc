#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// H7: drive the SAME EXIF/MakerNote byte stream into exif_data_load_data via
// the ExifLoader streaming API (exif_loader_write_data / exif_loader_get_data)
// instead of exif_data_new_from_data. This exercises the streaming loader's
// own ds/offset clamp-and-trust path feeding the unchecked maker-note load.
//
// Route-in not used by accepted harnesses: exif_loader_write_data (byte-at-a
// time / chunked accumulation path) plus exif_loader_get_data on a chunk-fed
// loader, followed by a mnote metamorphic cross-check against the one-shot
// exif_data_new_from_data parse.

static void touch_mnote(ExifData *image) {
    if (!image) return;
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char buf[256];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Carve a chunk size from the first byte so the fuzzer controls how the
    // streaming loader accumulates the data (incremental feed vs one blob).
    // This drives different ds/buffer-growth states into exif_loader_get_data
    // -> exif_data_load_data for the same underlying EXIF bytes.
    unsigned int chunk = (unsigned int)data[0];
    if (chunk == 0) chunk = 1;

    const uint8_t *payload = data;
    size_t payload_size = size;

    // --- Route A: streaming loader, chunk-fed ---
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        size_t off = 0;
        while (off < payload_size) {
            size_t n = payload_size - off;
            if (n > chunk) n = chunk;
            // exif_loader_write_data returns 0 when the loader has decided it
            // has all it needs; stop feeding then.
            unsigned char ret = exif_loader_write_data(
                loader, const_cast<unsigned char *>(payload + off),
                (unsigned int)n);
            off += n;
            if (ret == 0)
                break;
        }

        // Pull the parsed EXIF data out of the streaming loader. This is the
        // second public entry point into exif_data_load_data that no accepted
        // harness drives with incremental writes.
        ExifData *streamed = exif_loader_get_data(loader);
        if (streamed) {
            touch_mnote(streamed);

            // --- Metamorphic cross-check: the streaming loader and the
            // one-shot loader must agree on how many MakerNote entries the same
            // bytes yield. A divergence means one path trusted a length the
            // other clamped -> evidence of an incomplete fix. ---
            ExifData *oneshot = exif_data_new_from_data(payload, (unsigned int)payload_size);
            if (oneshot) {
                ExifMnoteData *mn_s = exif_data_get_mnote_data(streamed);
                ExifMnoteData *mn_o = exif_data_get_mnote_data(oneshot);
                if (mn_s && mn_o) {
                    int cs = exif_mnote_data_count(mn_s);
                    int co = exif_mnote_data_count(mn_o);
                    if (cs != co) {
                        fprintf(stderr,
                                "[oracle:mnote-count-mismatch] streaming=%d oneshot=%d\n",
                                cs, co);
                        std::abort();
                    }
                }
                touch_mnote(oneshot);
                exif_data_unref(oneshot);
            }

            exif_data_unref(streamed);
        }

        exif_loader_unref(loader);
    }

    return 0;
}