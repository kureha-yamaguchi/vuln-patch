#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* H3 route: exif_data_load_data via a second public entry point.
 *
 * Primary (anchor) path: feed (data, size) to exif_data_new_from_data
 * EXACTLY as the reference harness does so the recorded PoC still drives
 * the same bytes into exif_data_load_data -> interpret_maker_note ->
 * exif_mnote_data_apple_load and reaches exif_get_sshort.
 *
 * New route: ALSO stream the same bytes through the ExifLoader state
 * machine (exif_loader_write / exif_loader_get_data), which is the OTHER
 * public caller of exif_data_load_data. This exercises code no accepted
 * harness touches (exif_loader_new / exif_loader_write / exif_loader_get_data)
 * while driving the identical unchecked IFD-offset parse.
 */

static void run_loader(const uint8_t *data, size_t size) {
    ExifLoader *loader = exif_loader_new();
    if (!loader)
        return;

    /* Split the input across two writes so the streaming state machine is
     * actually exercised (not just one monolithic buffer). */
    unsigned int half = (unsigned int)(size / 2);

    exif_loader_write(loader, const_cast<unsigned char *>(data), half);
    if (size > half) {
        exif_loader_write(loader,
                          const_cast<unsigned char *>(data) + half,
                          (unsigned int)(size - half));
    }

    ExifData *ld = exif_loader_get_data(loader);
    if (ld) {
        /* Drive the parsed state the same way the reference harness does,
         * so on the fixed build the loader route gets fully explored. */
        exif_data_get_mnote_data(ld);
        ExifMnoteData *mn = exif_data_get_mnote_data(ld);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char vbuf[256];
                exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
            }
        }
        exif_data_fix(ld);
        exif_data_unref(ld);
    }

    exif_loader_unref(loader);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0)
        return 0;

    /* ---- New route first: stream the same bytes through the loader ---- */
    run_loader(data, size);

    /* ---- Anchor: identical byte-to-API mapping as the reference harness ---- */
    ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
    if (image) {
        exif_data_get_mnote_data(image);

        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char vbuf[1024];
                exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
            }
        }

        unsigned char *outbuf = nullptr;
        unsigned int outsz = 0;
        exif_data_save_data(image, &outbuf, &outsz);
        free(outbuf);

        exif_data_fix(image);
        exif_data_unref(image);
    }

    return 0;
}