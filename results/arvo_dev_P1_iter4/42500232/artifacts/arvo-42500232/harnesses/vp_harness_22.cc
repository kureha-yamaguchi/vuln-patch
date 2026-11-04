#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* H7: drive the same EXIF/MakerNote bytes through the ExifLoader streaming
 * API (exif_loader_write + exif_loader_get_data) instead of the direct
 * exif_data_new_from_data path, feeding the data incrementally so the
 * streaming loader's own length/offset accounting is exercised before the
 * unchecked maker-note load is reached. */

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
    if (size < 1)
        return 0;

    /* Carve a split point from the first byte so libFuzzer can vary how the
     * stream is chunked into exif_loader_write calls. The remaining bytes are
     * the EXIF payload (which may carry the 'Exif' header or a JPEG APP1
     * wrapper that the streaming loader must scan). */
    size_t split_sel = data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    if (plen == 0)
        return 0;

    /* Mutable copy because exif_loader_write takes a non-const buffer. */
    unsigned char *buf = (unsigned char *)malloc(plen);
    if (!buf)
        return 0;
    memcpy(buf, payload, plen);

    ExifLoader *loader = exif_loader_new();
    if (!loader) {
        free(buf);
        return 0;
    }

    /* Feed the payload in (up to) two chunks to exercise accumulation. */
    size_t split = plen ? (split_sel % (plen + 1)) : 0;
    if (split == 0 || split >= plen) {
        exif_loader_write(loader, buf, (unsigned int)plen);
    } else {
        exif_loader_write(loader, buf, (unsigned int)split);
        exif_loader_write(loader, buf + split, (unsigned int)(plen - split));
    }

    /* This triggers exif_data_load_data on the accumulated stream -> the
     * maker-note load path and ultimately exif_get_sshort. */
    ExifData *image = exif_loader_get_data(loader);

    if (image) {
        exif_data_get_mnote_data(image);
        data_dump(image);
        mnote_dump(image);

        unsigned char *out = NULL;
        unsigned int sz = 0;
        exif_data_save_data(image, &out, &sz);
        free(out);

        exif_data_fix(image);
        exif_data_unref(image);
    }

    exif_loader_unref(loader);
    free(buf);
    return 0;
}