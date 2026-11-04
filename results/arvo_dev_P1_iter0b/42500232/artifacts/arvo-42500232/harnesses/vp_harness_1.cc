#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Walk every EXIF content/entry and force value formatting, which drives
 * exif_entry_get_value -> exif_entry_format_value -> exif_get_short_convert
 * -> exif_get_short/exif_get_sshort along a different route into the same
 * offset-indexed read logic. */
static void dump_value(ExifEntry *entry, void *user_data) {
    (void)user_data;
    char buf[1024];
    exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
    (void)user_data;
    exif_content_foreach_entry(content, dump_value, NULL);
}

static void data_dump(ExifData *data) {
    exif_data_foreach_content(data, data_func, NULL);
}

/* Enumerate all MakerNote tags. exif_mnote_data_get_value ultimately routes
 * into the maker-note entry getters (canon/fuji/apple), which re-read the
 * same attacker-controlled offsets and sizes populated during load. */
static void mnote_dump(ExifData *data) {
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (!mn)
        return;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
        char buf[1024];
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        /* name/title too — different accessors over the same entry state */
        exif_mnote_data_get_name(mn, i);
        exif_mnote_data_get_title(mn, i);
        exif_mnote_data_get_description(mn, i);
    }
}

/* Reach exif_data_load_data a second time via the loader entry point
 * (exif_loader_get_data -> exif_data_load_data -> interpret_maker_note ->
 * exif_mnote_data_apple_load), i.e. a sibling public route into the
 * same crash frame that the direct new_from_data path uses. */
static void loader_route(const uint8_t *data, size_t size) {
    ExifLoader *loader = exif_loader_new();
    if (!loader)
        return;
    exif_loader_write(loader, const_cast<unsigned char *>(data),
                      (unsigned int)size);
    ExifData *ed = exif_loader_get_data(loader);
    if (ed) {
        exif_data_get_mnote_data(ed);
        data_dump(ed);
        mnote_dump(ed);
        exif_data_unref(ed);
    }
    exif_loader_unref(loader);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ANCHOR: identical bytes-to-API mapping as the reference harness, so the
     * recorded PoC remains a valid seed that drives
     * exif_data_new_from_data -> exif_data_load_data -> interpret_maker_note
     * -> exif_mnote_data_load -> exif_mnote_data_apple_load -> exif_get_short
     * -> exif_get_sshort. */
    ExifData *image = exif_data_new_from_data(data, (unsigned int)size);

    if (image) {
        /* Primary exploration: force the maker-note to be interpreted and all
         * its entries/values to be materialised, exercising the OOB-prone
         * offset arithmetic both in load and in the entry value getters. */
        exif_data_get_mnote_data(image);
        data_dump(image);
        mnote_dump(image);

        /* Round-trip: save the parsed data back out, then re-parse the saved
         * buffer. The re-parse re-enters the same load path with a freshly
         * serialised maker-note, a sibling way to reach the crash frame with
         * a buffer whose size/offset relationship differs from the input. */
        unsigned char *out = NULL;
        unsigned int out_sz = 0;
        exif_data_save_data(image, &out, &out_sz);
        if (out && out_sz) {
            ExifData *reparse = exif_data_new_from_data(out, out_sz);
            if (reparse) {
                exif_data_get_mnote_data(reparse);
                data_dump(reparse);
                mnote_dump(reparse);
                exif_data_unref(reparse);
            }
        }
        free(out);

        exif_data_fix(image);
        /* Re-run value extraction after fix-up: fix may synthesise/adjust
         * entries, and running the getters again re-walks the same buffers. */
        data_dump(image);
        mnote_dump(image);

        exif_data_unref(image);
    }

    /* Sibling entry point: reach exif_data_load_data through the loader. */
    loader_route(data, size);

    return 0;
}