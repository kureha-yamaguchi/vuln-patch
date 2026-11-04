#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-mnote-data.h>

// Fully drain the mnote data: count tags and extract every value.
// This reaches mnote_*_entry_get_value paths that call exif_get_sshort
// on entry->data buffers whose sizes/offsets were derived from the same
// unchecked attacker-controlled fields that size the apple_load loop.
static int drain_mnote(ExifData *image) {
    if (!image) return -1;
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (!mn) return -1;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
        char buf[1024];
        // Exercises mnote_canon_entry_get_value / mnote_fuji_entry_get_value
        // / apple entry value formatting -> exif_get_short/sshort over
        // entry data whose bounds were never re-validated against buf_size.
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        // Also pull the tag/title/name metadata paths.
        exif_mnote_data_get_name(mn, i);
        exif_mnote_data_get_title(mn, i);
        exif_mnote_data_get_description(mn, i);
    }
    return num;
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
    if (size == 0) return 0;

    // ---- ANCHOR: identical bytes-to-API mapping as the reference harness. ----
    // This drives exif_data_new_from_data -> exif_data_load_data ->
    // interpret_maker_note -> exif_mnote_data_load -> exif_mnote_data_apple_load
    // -> exif_get_short -> exif_get_sshort, exactly as the PoC did.
    ExifData *image_a = exif_data_new_from_data(data, static_cast<unsigned int>(size));

    int count_a = -1;
    if (image_a) {
        exif_data_get_mnote_data(image_a);
        data_dump(image_a);
        count_a = drain_mnote(image_a);

        unsigned char *outbuf = NULL;
        unsigned int outsz = 0;
        exif_data_save_data(image_a, &outbuf, &outsz);
        free(outbuf);

        exif_data_fix(image_a);
    }

    // ---- EXPLORE 1: metamorphic determinism oracle. ----
    // Parsing the same immutable bytes twice must yield the same number of
    // MakerNote entries. The root cause is an unchecked offset/length used to
    // size and index into the MakerNote buffer; if a fix merely masks the OOB
    // read (e.g. clamps dofs without making tcount consistent) the entry count
    // or extraction could diverge between runs or against the re-parse. A
    // correct implementation is deterministic here.
    ExifData *image_b = exif_data_new_from_data(data, static_cast<unsigned int>(size));
    int count_b = -1;
    if (image_b) {
        count_b = drain_mnote(image_b);
    }
    if (image_a && image_b && count_a != count_b) {
        fprintf(stderr,
                "[oracle:mnote-count-nondeterministic] first parse yielded %d "
                "MakerNote entries, second parse yielded %d for identical input\n",
                count_a, count_b);
        std::abort();
    }

    if (image_a) exif_data_unref(image_a);
    if (image_b) exif_data_unref(image_b);

    // ---- EXPLORE 2: sibling entry path via ExifLoader. ----
    // exif_loader_get_data() reaches exif_data_load_data() through a different
    // caller than exif_data_new_from_data(). Feeding the bytes in fragmented
    // chunks drives the loader's incremental assembly and then the same
    // MakerNote parse, which the fix (if any) may not harden on this path.
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            // Split the input into two chunks so the loader's streaming
            // reassembly path is exercised, not just a single write.
            size_t half = size / 2;
            if (half > 0)
                exif_loader_write(loader, const_cast<unsigned char *>(data),
                                  static_cast<unsigned int>(half));
            if (size - half > 0)
                exif_loader_write(loader,
                                  const_cast<unsigned char *>(data + half),
                                  static_cast<unsigned int>(size - half));

            ExifData *image_c = exif_loader_get_data(loader);
            if (image_c) {
                exif_data_get_mnote_data(image_c);
                data_dump(image_c);
                drain_mnote(image_c);
                exif_data_fix(image_c);
                exif_data_unref(image_c);
            }
            exif_loader_unref(loader);
        }
    }

    return 0;
}