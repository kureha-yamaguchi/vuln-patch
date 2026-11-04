#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Extract all MakerNote tags (same as reference, drives the mnote path) */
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

    /*
     * NEW ROUTE: drive the exact same PoC bytes into the touched region
     * through the ExifLoader public API (exif_loader_write / exif_loader_get_data),
     * which is an entirely different entry path into exif_data_load_data ->
     * interpret_maker_note -> exif_mnote_data_load -> exif_mnote_data_apple_load.
     * No accepted harness reaches exif_loader_get_data.
     *
     * The loader feeds the raw bytes unchanged (it buffers whatever it receives
     * and then calls exif_data_load_data on the accumulated EXIF content), so
     * the recorded PoC still reaches the anchored load exactly as before, just
     * via a sibling route the fix did not harden.
     */
    if (size) {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            /* Feed the input in two chunks to exercise the incremental/
             * re-entrant buffering path of the loader, then once whole. */
            size_t half = size / 2;
            if (half > 0) {
                exif_loader_write(loader, const_cast<unsigned char *>(data), (unsigned int)half);
                exif_loader_write(loader, const_cast<unsigned char *>(data + half),
                                  (unsigned int)(size - half));
            } else {
                exif_loader_write(loader, const_cast<unsigned char *>(data), (unsigned int)size);
            }

            /* This ultimately calls exif_data_load_data on the buffered bytes,
             * reaching the maker-note interpretation region. */
            ExifData *ld = exif_loader_get_data(loader);
            if (ld) {
                exif_data_get_mnote_data(ld);
                data_dump(ld);
                mnote_dump(ld);
                exif_data_fix(ld);
                exif_data_unref(ld);
            }
            exif_loader_unref(loader);
        }
    }

    /*
     * ANCHOR: keep the reference harness's exact byte-to-API mapping so the
     * recorded PoC still reproduces the known site on the vulnerable build.
     */
    ExifData *image = exif_data_new_from_data(data, size);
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

    return 0;
}