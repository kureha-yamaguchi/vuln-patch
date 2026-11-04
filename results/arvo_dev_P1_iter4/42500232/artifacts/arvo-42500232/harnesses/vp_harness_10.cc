#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Extract all MakerNote tags, driving the parsed state deeper. */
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

static void dump_value(ExifEntry *entry, void *user_data) {
    char buf[1024];
    exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
    exif_content_foreach_entry(content, dump_value, NULL);
}

static void data_dump(ExifData *data) {
    exif_data_foreach_content(data, data_func, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /*
     * H7 route: deliver the same EXIF byte stream through the ExifLoader
     * streaming API (exif_loader_write + exif_loader_get_data) instead of
     * exif_data_new_from_data. This exercises exif_data_load_data via a
     * different public entry point (exif_loader_get_data) that accumulates
     * the data incrementally and may clamp/truncate differently.
     *
     * We keep the PoC bytes-to-API mapping intact: the whole (data, size)
     * buffer is the EXIF/TIFF/MakerNote stream, fed verbatim (no re-encode,
     * no length prefix). We split the feed into chunks so the loader's
     * buffered accumulation path runs.
     */

    ExifLoader *loader = exif_loader_new();
    if (!loader)
        return 0;

    /* Carve a chunk size from the first byte so the fuzzer can vary how the
     * stream is split across writes, exercising the loader's buffered
     * accumulation differently without altering the payload itself. */
    size_t chunk = (size_t)data[0];
    if (chunk == 0)
        chunk = size;

    size_t off = 0;
    while (off < size) {
        size_t n = size - off;
        if (n > chunk)
            n = chunk;
        /* exif_loader_write returns nonzero while it wants more data. */
        unsigned char want_more =
            exif_loader_write(loader, const_cast<unsigned char *>(data + off),
                              (unsigned int)n);
        off += n;
        if (!want_more)
            break;
    }

    /* This ultimately calls exif_data_load_data() through the streaming
     * loader entry point. */
    ExifData *image = exif_loader_get_data(loader);

    if (image) {
        exif_data_get_mnote_data(image);
        data_dump(image);
        mnote_dump(image);

        unsigned char *buf = NULL;
        unsigned int sz = 0;
        exif_data_save_data(image, &buf, &sz);
        free(buf);

        exif_data_fix(image);
        exif_data_unref(image);
    }

    exif_loader_unref(loader);
    return 0;
}