#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Extract all MakerNote tags, driving the Apple maker-note parser output. */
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
     * NEW ROUTE: reach exif_data_load_data -> interpret_maker_note ->
     * exif_mnote_data_load -> exif_mnote_data_apple_load through the
     * ExifLoader path (exif_loader_write / exif_loader_get_data) instead
     * of exif_data_new_from_data. The loader forwards the accumulated raw
     * bytes to exif_data_load_data unchanged, so the recorded PoC bytes
     * reach the touched region with the SAME byte-to-API mapping.
     *
     * We split the buffer into two writes to exercise the loader's
     * incremental-accumulation state machine as an additional route
     * variation, but the concatenated bytes equal (data, size) exactly.
     */
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        size_t split = size / 2;
        if (split > 0)
            exif_loader_write(loader, const_cast<unsigned char *>(data), (unsigned int) split);
        if (size - split > 0)
            exif_loader_write(loader,
                              const_cast<unsigned char *>(data) + split,
                              (unsigned int) (size - split));

        ExifData *ldimage = exif_loader_get_data(loader);
        if (ldimage) {
            /* Drive the parsed Apple maker-note data through consumers,
               and exercise byte-order query / fix on this route. */
            exif_data_get_byte_order(ldimage);
            mnote_dump(ldimage);
            exif_data_fix(ldimage);
            exif_data_unref(ldimage);
        }
        exif_loader_unref(loader);
    }

    /*
     * ANCHOR: also drive the exact PoC bytes through the direct
     * exif_data_new_from_data path, preserving the reference harness's
     * byte-to-API mapping so the seed still reproduces on the vulnerable
     * build and the fix is really tested on the fixed build.
     */
    ExifData *image = exif_data_new_from_data(data, (unsigned int) size);
    if (image) {
        exif_data_get_mnote_data(image);
        mnote_dump(image);
        exif_data_fix(image);
        exif_data_unref(image);
    }

    return 0;
}