#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * NEW ROUTE into the touched region (exif_mnote_data_apple_load via
 * interpret_maker_note / exif_data_load_data):
 *
 * Instead of exif_data_new_from_data(), drive the SAME PoC bytes through the
 * ExifLoader incremental path -> exif_loader_write() -> exif_loader_get_data().
 * exif_loader_get_data() internally calls exif_data_load_data(), which reaches
 * interpret_maker_note() and ultimately exif_mnote_data_apple_load(). This is a
 * different public entry point into the region than exif_data_new_from_data(),
 * exercising the loader's own chunking/accumulation code before the parse.
 *
 * To keep the recorded-PoC byte->API mapping valid, we feed the exact bytes
 * (no prefix consumed, no re-encoding) in a single write. Mutations that split
 * across multiple writes are also explored by varying the chunk size from the
 * first input byte, but the whole buffer is always delivered unchanged.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Derive a chunk size from the first byte so mutations can explore the
     * loader's multi-write accumulation path, but always deliver every byte. */
    size_t chunk = (size_t)data[0] + 1;
    if (chunk == 0)
        chunk = size;

    ExifLoader *loader = exif_loader_new();
    if (!loader)
        return 0;

    size_t off = 0;
    while (off < size) {
        size_t n = size - off;
        if (n > chunk)
            n = chunk;
        /* exif_loader_write returns non-zero while it still wants more data */
        exif_loader_write(loader, const_cast<unsigned char *>(data + off), (unsigned int)n);
        off += n;
    }

    /* This is the anchored call into the touched region: exif_loader_get_data
     * -> exif_data_load_data -> interpret_maker_note -> exif_mnote_data_load
     * -> exif_mnote_data_apple_load. */
    ExifData *image = exif_loader_get_data(loader);

    if (image) {
        /* Drive the parsed MakerNote state so the loaded apple entries get
         * walked, plus the generic content walk. */
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char buf[256];
                exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
            }
        }
        exif_data_fix(image);
        exif_data_unref(image);
    }

    exif_loader_unref(loader);
    return 0;
}