#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Extract all MakerNote tags, same deep drive the reference uses. */
static void mnote_dump(ExifData *data) {
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char buf[1024];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /*
     * NEW ROUTE: feed the SAME PoC bytes into the region through the
     * ExifLoader streaming interface rather than exif_data_new_from_data.
     *
     * exif_loader_write() auto-detects a raw EXIF block and, on
     * exif_loader_get_data(), calls exif_data_load_data() ->
     * interpret_maker_note() -> exif_mnote_data_load() ->
     * exif_mnote_data_apple_load(). This is a public entry point
     * (exif_loader_* streaming) that no accepted harness drives into
     * the apple maker-note parser, so it opens a distinct path into
     * the touched region.
     */
    ExifLoader *loader = exif_loader_new();
    if (!loader)
        return 0;

    /* Stream the bytes in chunks so the loader's incremental state
     * machine is exercised differently from a single bulk load. */
    {
        size_t off = 0;
        /* Chunk size derived from the first byte to vary the split. */
        size_t chunk = (size_t)data[0];
        if (chunk == 0)
            chunk = 7;
        while (off < size) {
            size_t n = chunk;
            if (n > size - off)
                n = size - off;
            if (exif_loader_write(loader, (unsigned char *)(data + off), (unsigned int)n) == 0)
                break;
            off += n;
        }
    }

    /* This triggers the actual parse: exif_data_load_data and below. */
    ExifData *image = exif_loader_get_data(loader);
    exif_loader_unref(loader);

    if (image) {
        exif_data_get_mnote_data(image);
        mnote_dump(image);
        exif_data_fix(image);
        exif_data_unref(image);
    }

    return 0;
}