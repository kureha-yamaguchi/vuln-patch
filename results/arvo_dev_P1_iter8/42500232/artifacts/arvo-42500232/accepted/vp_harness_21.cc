#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Extract all MakerNote tags (same as reference) */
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
     * ---- NEW ROUTE (H8): the streaming loader entry point ----
     *
     * exif_loader_write() + exif_loader_get_data() reach
     * exif_data_load_data() -> interpret_maker_note() -> the Apple
     * maker-note loader through a DIFFERENT public entry point than
     * exif_data_new_from_data().  We drive the exact same fuzz bytes
     * through it, optionally chunked so the loader state machine and
     * its internal small-buffer / size accounting are exercised.
     *
     * The loader recognizes a raw "Exif\0\0" prefix (same signature the
     * PoC uses) as well as JPEG APPn framing, so the PoC bytes flow in
     * without re-encoding.  We carve a chunk size from the first byte so
     * libFuzzer can explore both single-shot and fragmented delivery.
     */
    if (size >= 1 && data) {
        ExifLoader *l = exif_loader_new();
        if (l) {
            /* Carve a chunk size; 0 means feed everything at once. */
            unsigned int chunk = (unsigned int)data[0];
            if (chunk == 0 || chunk > size) chunk = (unsigned int)size;

            /* Feed the WHOLE byte stream (not a consumed prefix) through
             * the loader in chunks.  We copy into a mutable buffer because
             * exif_loader_write takes a non-const buffer. */
            unsigned char *mut = (unsigned char *)malloc(size ? size : 1);
            if (mut) {
                memcpy(mut, data, size);
                size_t off = 0;
                while (off < size) {
                    unsigned int n = (unsigned int)(size - off);
                    if (n > chunk) n = chunk;
                    unsigned char cont = exif_loader_write(l, mut + off, n);
                    off += n;
                    if (!cont) break;  /* loader signalled it is done/failed */
                }

                /* Trigger the actual parse: exif_data_load_data() and the
                 * maker-note interpretation run inside here. */
                ExifData *led = exif_loader_get_data(l);
                if (led) {
                    exif_data_get_mnote_data(led);
                    data_dump(led);
                    mnote_dump(led);
                    exif_data_unref(led);
                }
                free(mut);
            }
            exif_loader_unref(l);
        }
    }

    /*
     * ---- ANCHOR: identical byte-to-API mapping as the reference
     * harness so the recorded PoC still reaches the known crash site
     * exactly the way it was shaped to. ----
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