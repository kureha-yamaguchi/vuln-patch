#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * New route into the touched region (exif_mnote_data_apple_load):
 *
 * Instead of exif_data_new_from_data(), drive the identical PoC bytes
 * through the ExifLoader streaming API, which reaches
 *   exif_loader_get_data() -> exif_data_load_data() -> interpret_maker_note()
 *   -> exif_mnote_data_load() -> exif_mnote_data_apple_load()
 *
 * This is the "route-in" named in exif_loader_get_data, a public entry
 * point no accepted harness currently calls. The bytes-to-API mapping is
 * preserved: the whole (data,size) buffer is fed as raw EXIF/image data,
 * exactly the shape the recorded PoC was built for.
 *
 * To additionally cover a different slice and leave room for mutation, we
 * feed the data in two chunks so the loader's internal state machine
 * (header detection, length accumulation) is exercised, then retrieve the
 * ExifData and walk its MakerNote tags.
 */

static void mnote_walk(ExifData *data) {
    if (!data) return;
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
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

    /* Route A: streaming loader (new, uncovered path into the region). */
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        /* Split the input so the loader's incremental state machine runs.
         * The concatenation of chunks == the original PoC bytes, so the
         * seed remains valid. */
        size_t half = size / 2;
        if (half > 0)
            exif_loader_write(loader, const_cast<unsigned char *>(data), (unsigned int)half);
        if (size - half > 0)
            exif_loader_write(loader,
                              const_cast<unsigned char *>(data + half),
                              (unsigned int)(size - half));

        ExifData *streamed = exif_loader_get_data(loader);
        if (streamed) {
            /* Drive the parsed state, including the MakerNote tags that
             * live in the touched Apple loader. */
            mnote_walk(streamed);
            exif_data_fix(streamed);
            exif_data_unref(streamed);
        }
        exif_loader_unref(loader);
    }

    return 0;
}