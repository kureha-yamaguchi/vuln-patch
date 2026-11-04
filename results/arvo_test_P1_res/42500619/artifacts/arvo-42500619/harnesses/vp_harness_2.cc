#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Walk every MakerNote tag, forcing the loaded MnoteData to be materialised
 * and its per-entry data decoded (this is what pulls execution through
 * exif_mnote_data_apple_load's entries[] after the parse completes). */
static int mnote_walk(ExifData *data) {
    int num = 0;
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (mn) {
        num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char buf[1024];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
            exif_mnote_data_get_name(mn, i);
            exif_mnote_data_get_title(mn, i);
        }
    }
    return num;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- ROUTE A (new): drive the SAME bytes through the loader path. ----
     * exif_loader_write() accumulates data and exif_loader_get_data()
     * invokes exif_data_load_data() -> interpret_maker_note() ->
     * exif_mnote_data_load() -> exif_mnote_data_apple_load(). This is a
     * different caller edge into the crash region than exif_data_new_from_data.
     * We feed the bytes in two chunks to exercise the loader's incremental
     * state machine before the anchored parse happens. */
    int loader_count = -1;
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            size_t half = size / 2;
            if (half > 0)
                exif_loader_write(loader, const_cast<unsigned char *>(data),
                                  (unsigned int) half);
            if (size - half > 0)
                exif_loader_write(loader,
                                  const_cast<unsigned char *>(data + half),
                                  (unsigned int) (size - half));

            ExifData *ld = exif_loader_get_data(loader);
            if (ld) {
                loader_count = mnote_walk(ld);
                exif_data_fix(ld);
                exif_data_unref(ld);
            }
            exif_loader_unref(loader);
        }
    }

    /* ---- ROUTE B (anchor): the recorded-PoC mapping, verbatim. ----
     * Same bytes-to-API mapping as the reference harness so the seed stays
     * valid: exif_data_new_from_data(data, size). This reproduces the known
     * route into exif_mnote_data_apple_load if the input triggers it. */
    int direct_count = -1;
    {
        ExifData *image = exif_data_new_from_data(data, (unsigned int) size);
        if (image) {
            direct_count = mnote_walk(image);

            unsigned char *out = NULL;
            unsigned int outsz = 0;
            exif_data_save_data(image, &out, &outsz);
            free(out);

            exif_data_fix(image);
            exif_data_unref(image);
        }
    }

    /* ---- Metamorphic oracle ----
     * Both entry points ultimately call exif_data_load_data() on the exact
     * same bytes. Any correct implementation must therefore agree on the
     * number of MakerNote entries it decodes. If the loader path and the
     * direct path both produced a MakerNote but disagree on its tag count,
     * the parse is non-deterministic across call paths — a real defect
     * independent of whether a sanitizer fires. */
    if (loader_count >= 0 && direct_count >= 0 &&
        loader_count != direct_count) {
        fprintf(stderr,
                "[oracle:mnote-count-mismatch] loader=%d direct=%d\n",
                loader_count, direct_count);
        std::abort();
    }

    return 0;
}