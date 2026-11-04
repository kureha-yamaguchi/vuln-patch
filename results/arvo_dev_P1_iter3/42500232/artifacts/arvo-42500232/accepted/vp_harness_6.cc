#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Extract all MakerNote tags */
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
     * ROUTE: drive the exact same PoC bytes through the alternate public
     * entry point exif_loader_write() + exif_loader_get_data(), which
     * funnels into exif_data_load_data() -> interpret_maker_note() ->
     * exif_mnote_data_apple_load() -> exif_get_short/exif_get_sshort,
     * the same unbounded-offset region as the recorded crash, but via a
     * chunked-feed code path the main fix may not cover.
     *
     * IMPORTANT: the whole (data, size) buffer is fed to the loader with
     * NO prefix consumed and NO re-encoding, so the recorded PoC remains a
     * valid crash seed through this route. We derive only a chunk size for
     * exploration; the bytes themselves are untouched and start at offset 0.
     */

    /* Derive a chunk size from the final byte so libFuzzer can vary the
     * incremental feed shape without altering the leading EXIF/MakerNote
     * structure that the parser reads. Default to one shot. */
    size_t chunk = size;
    if (size >= 2) {
        /* use last byte to pick a split granularity; never zero */
        unsigned int sel = data[size - 1];
        if (sel != 0) {
            chunk = (size / ((sel & 0x7) + 1)) + 1;
        }
        if (chunk == 0)
            chunk = size;
    }

    ExifLoader *loader = exif_loader_new();
    if (loader) {
        size_t off = 0;
        while (off < size) {
            size_t n = chunk;
            if (n > size - off)
                n = size - off;
            /* exif_loader_write takes a non-const pointer in some versions;
             * pass the raw bytes verbatim, no copy/transform. */
            if (!exif_loader_write(loader, const_cast<unsigned char *>(data + off),
                                   (unsigned int) n))
                break;
            off += n;
        }

        /* This drives exif_data_load_data on the accumulated buffer --
         * the same deep parse as the reference harness, through a distinct
         * public entry. */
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

    /*
     * ANCHOR: also feed the identical bytes through the original entry so
     * the recorded PoC still reaches exif_data_new_from_data exactly as the
     * reference harness mapped it. On the vulnerable build the loader route
     * above already hits the crash; on the fixed build this ensures the
     * primary mapping is exercised too.
     */
    ExifData *image = exif_data_new_from_data(data, (unsigned int) size);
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