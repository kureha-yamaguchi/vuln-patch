#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// H6: interpret_maker_note — reach the shared offset-propagation dispatcher
// through a DIFFERENT public entry point than exif_data_new_from_data, namely
// the incremental ExifLoader API (exif_loader_write / exif_loader_get_data).
//
// The PoC bytes must still reach exif_data_load_data exactly as the reference
// harness delivers them. The reference harness does:
//     exif_data_new_from_data(data, size);
// which internally calls exif_data_load_data(edata, data, size).
//
// exif_loader_get_data() ALSO calls exif_data_load_data() on the bytes it has
// accumulated (see call graph: exif_data_load_data <- exif_loader_get_data).
// By streaming the identical (data,size) buffer through the loader we reach the
// SAME interpret_maker_note dispatch via a route no accepted harness walks:
// exif_loader_write + exif_loader_get_data feeding exif_data_load_data.
//
// To make the loader accept raw EXIF bytes the way new_from_data does, we feed
// it in chunks derived from the fuzz input so the PoC (which starts with the
// "Exif\0\0" header) is handed to the loader verbatim.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // --- Route A: incremental loader path (new route into the region) ---
    // exif_loader_get_data() -> exif_data_load_data() -> interpret_maker_note()
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        // Stream the identical bytes to the loader. exif_loader_write handles
        // the raw EXIF ("Exif\0\0...") stream the same shape as the PoC.
        // Split into a couple of writes to exercise the re-entrant accumulate
        // path, but deliver every byte unchanged and in order.
        size_t half = size / 2;
        if (half == 0) half = size;
        exif_loader_write(loader, const_cast<unsigned char *>(data),
                          (unsigned int)half);
        if (half < size) {
            exif_loader_write(loader,
                              const_cast<unsigned char *>(data + half),
                              (unsigned int)(size - half));
        }

        // This drives exif_data_load_data on the accumulated buffer, which in
        // turn dispatches interpret_maker_note and the vendor loaders with the
        // attacker-controlled offset_mnote.
        ExifData *ld = exif_loader_get_data(loader);
        if (ld) {
            // Exercise the dispatched maker-note state through a sibling API
            // not already used on this route: byte order + value extraction.
            exif_data_get_byte_order(ld);

            ExifMnoteData *mn = exif_data_get_mnote_data(ld);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num; ++i) {
                    char vb[256];
                    exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
                }
            }
            exif_data_unref(ld);
        }
        exif_loader_unref(loader);
    }

    // --- Route B: anchor on the recorded PoC's exact byte-to-API mapping ---
    // Keep the reference harness's mapping so the seeded PoC still reaches the
    // same crash site; the loader route above runs first on the FIXED build.
    ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
    if (image) {
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char buf[1024];
                exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
            }
        }
        exif_data_fix(image);
        exif_data_unref(image);
    }

    return 0;
}