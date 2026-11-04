#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H7: mnote_canon_entry_count_values route.
 *
 * Keep the reference harness byte-to-API mapping EXACTLY: pass (data, size)
 * straight to exif_data_new_from_data so the recorded Apple-maker-note PoC
 * still reaches exif_get_sshort along the known path.
 *
 * Then open a NEW route: use the streaming loader entry point
 * (exif_loader_new / exif_loader_write_data / exif_loader_get_data) as a
 * second, independent parse of the same bytes, and drive the resulting
 * maker-note through the enumeration path (exif_mnote_data_get_name /
 * exif_mnote_data_get_title / exif_mnote_data_get_description), which for
 * a Canon maker note walks mnote_canon_entry_count_values -> exif_get_short.
 *
 * The Canon dialect is reached whenever the fuzzer mutates the EXIF header's
 * MakerNote tag into a Canon-identifying shape; the loader route gives it a
 * different public entry point to get there.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    /* ---- Route 1 (anchor): exactly the reference mapping. ---- */
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
        /* Drive the maker-note enumeration path: this reaches the vendor
         * entry count/value helpers (mnote_canon_entry_count_values for a
         * Canon maker note) that compute entry->size - 2 and call
         * exif_get_short(entry->data). */
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            /* Name/title/description getters walk the vendor entry tables,
             * which call the count helpers that trust entry->size >= 2. */
            exif_mnote_data_get_name(mn, 0);

            unsigned int num = (unsigned int) exif_mnote_data_count(mn);
            for (unsigned int i = 0; i < num; ++i) {
                exif_mnote_data_get_name(mn, i);
                exif_mnote_data_get_title(mn, i);
                exif_mnote_data_get_description(mn, i);
                char vbuf[64];
                exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
            }
        }
        exif_data_unref(image);
    }

    /* ---- Route 2 (new public entry point): the streaming loader. ---- */
    /* Feed the SAME bytes through exif_loader_write_data in a few chunks so
     * the loader state machine reconstructs the EXIF block and ultimately
     * calls exif_data_load_data -> interpret_maker_note on them, a different
     * public path into the same region than exif_data_new_from_data. */
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        /* Split the input into two chunks to exercise the incremental path. */
        size_t half = size / 2;
        if (half == 0) half = size;
        exif_loader_write_data(loader, const_cast<unsigned char *>(data),
                               (unsigned int) half);
        if (half < size) {
            exif_loader_write_data(loader,
                                   const_cast<unsigned char *>(data + half),
                                   (unsigned int) (size - half));
        }

        ExifData *limg = exif_loader_get_data(loader);
        if (limg) {
            ExifMnoteData *lmn = exif_data_get_mnote_data(limg);
            if (lmn) {
                unsigned int lnum = (unsigned int) exif_mnote_data_count(lmn);
                /* Also touch index 0 unconditionally in case count is odd. */
                exif_mnote_data_get_name(lmn, 0);
                exif_mnote_data_get_title(lmn, 0);
                exif_mnote_data_get_description(lmn, 0);
                for (unsigned int i = 0; i < lnum; ++i) {
                    char lb[64];
                    exif_mnote_data_get_value(lmn, i, lb, sizeof(lb));
                    exif_mnote_data_get_name(lmn, i);
                }
            }
            exif_data_unref(limg);
        }
        exif_loader_unref(loader);
    }

    return 0;
}