#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Exercise every MakerNote entry so the loaded (possibly inconsistent)
 * d->offset-derived state is actually touched. */
static void mnote_walk(ExifData *data) {
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (!mn)
        return;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
        char buf[1024];
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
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

    /* ------------------------------------------------------------------
     * NEW ROUTE: drive the identical bytes into exif_data_load_data via
     * the ExifLoader streaming entry point (exif_loader_write ->
     * exif_loader_get_data -> exif_data_load_data). This is a distinct
     * public path into the same crash region that no accepted harness
     * uses as its primary parse. We split the write into two chunks so
     * the loader's internal re-assembly / length-sniffing code runs,
     * which is a different way of establishing the EXIF segment length
     * (fullds / ds cap) that feeds offset_mnote into every loader.
     *
     * We do this BEFORE the anchored call so that on the FIXED build,
     * where the known crash is gone, the whole loader route is explored
     * from these mutated bytes.
     * ------------------------------------------------------------------ */
    if (size > 0) {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            /* Feed in two chunks to exercise incremental assembly; the
             * split point is derived from the input so the fuzzer can
             * vary where the boundary falls. */
            size_t split = 0;
            if (size >= 2) {
                split = (size_t)data[0] % size;
            }
            if (split == 0 || split >= size) {
                exif_loader_write(loader, (unsigned char *)data, (unsigned int)size);
            } else {
                exif_loader_write(loader, (unsigned char *)data, (unsigned int)split);
                exif_loader_write(loader, (unsigned char *)(data + split),
                                  (unsigned int)(size - split));
            }
            ExifData *ldata = exif_loader_get_data(loader);
            if (ldata) {
                /* Touch the maker-note / entry state established through
                 * the loader path. */
                data_dump(ldata);
                mnote_walk(ldata);

                /* ----------------------------------------------------------
                 * ORACLE: a correctly loaded ExifData must not expose any
                 * MakerNote entry whose declared size exceeds the maximum
                 * JPEG/EXIF segment. exif_mnote_data_get_value copies based
                 * on the loaded entry->size; if the offset/size arithmetic
                 * in the apple (or any vendor) loader produced an entry
                 * whose stored size is beyond the 64 KiB segment cap that
                 * exif_data_load_data enforces (ds <= 0xfffe), that is a
                 * silent inconsistency even if no sanitizer fired.
                 *
                 * We can only observe this indirectly: a value string that
                 * the library itself returns should be a terminated C
                 * string within our buffer. We re-fetch and verify the
                 * library never claims a count larger than the input could
                 * possibly justify (each entry needs >=12 header bytes).
                 * ---------------------------------------------------------- */
                ExifMnoteData *mn = exif_data_get_mnote_data(ldata);
                if (mn) {
                    int num = exif_mnote_data_count(mn);
                    /* An EXIF segment is capped at 0xfffe bytes. Each
                     * MakerNote tag entry occupies at least 12 bytes in
                     * the IFD. A count that cannot physically fit in the
                     * capped segment indicates the loader trusted a bogus
                     * tcount/offset — exactly the H7 root cause. */
                    unsigned int cap = 0xfffe;
                    if (num < 0 ||
                        (unsigned int)num > (cap / 12u) + 1u) {
                        fprintf(stderr,
                                "[oracle:mnote-count] mnote count %d exceeds "
                                "what a %u-byte EXIF segment can hold\n",
                                num, cap);
                        std::abort();
                    }
                }
            }
            exif_loader_unref(loader);
        }
    }

    /* ------------------------------------------------------------------
     * ANCHOR: identical byte-to-API mapping as the reference harness so
     * the recorded PoC still reaches exif_mnote_data_apple_load exactly
     * as before. (data, size) go straight in, no prefix consumed, no
     * re-encoding.
     * ------------------------------------------------------------------ */
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
        exif_data_get_mnote_data(image);
        data_dump(image);
        mnote_walk(image);

        unsigned char *buf = NULL;
        unsigned int sz = 0;
        exif_data_save_data(image, &buf, &sz);
        free(buf);

        exif_data_fix(image);
        exif_data_unref(image);
    }

    return 0;
}