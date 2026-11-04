#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Oracle: the two public parse routes into exif_data_load_data
 * (exif_data_new_from_data vs exif_loader_write/exif_loader_get_data)
 * must agree on whether a MakerNote was interpreted, because they
 * feed the same bytes to the same internal loader path. A divergence
 * means one route hardened the overflow and the other did not. */

static int mnote_tag_count(ExifData *ed) {
    if (!ed) return -1;
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (!mn) return 0;
    return exif_mnote_data_count(mn) + 1; /* +1 to distinguish "present, 0 tags" from "absent" */
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    /* ---- Route A: the loader (chunked) path into exif_data_load_data ----
     * This drives the SAME PoC bytes through exif_loader_write +
     * exif_loader_get_data, which reaches interpret_maker_note and
     * exif_mnote_data_apple_load via a public entry point that no
     * accepted harness uses as the primary parse route. */
    int loader_count = -1;
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            /* Feed the bytes in two fragments to exercise the loader's
             * incremental assembly state before interpretation. */
            size_t half = size / 2;
            if (half > 0) {
                exif_loader_write(loader, const_cast<unsigned char *>(data), (unsigned int)half);
            }
            exif_loader_write(loader,
                              const_cast<unsigned char *>(data + half),
                              (unsigned int)(size - half));

            ExifData *led = exif_loader_get_data(loader);
            if (led) {
                loader_count = mnote_tag_count(led);

                /* Exercise the interpreted MakerNote entries through the
                 * loader-produced ExifData. */
                ExifMnoteData *mn = exif_data_get_mnote_data(led);
                if (mn) {
                    int num = exif_mnote_data_count(mn);
                    for (int i = 0; i < num; ++i) {
                        char buf[256];
                        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
                    }
                }
                exif_data_unref(led);
            }
            exif_loader_unref(loader);
        }
    }

    /* ---- Route B: the direct exif_data_new_from_data path (the anchor) ----
     * Keep the reference harness byte-to-API mapping exactly so the
     * recorded PoC still reaches exif_mnote_data_apple_load's memcpy. */
    int direct_count = -1;
    {
        ExifData *ed = exif_data_new_from_data(data, (unsigned int)size);
        if (ed) {
            direct_count = mnote_tag_count(ed);

            ExifMnoteData *mn = exif_data_get_mnote_data(ed);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num; ++i) {
                    char buf[256];
                    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
                }
            }
            exif_data_unref(ed);
        }
    }

    /* ---- Metamorphic oracle ----
     * When the loader path successfully wraps the identical bytes with
     * the EXIF header already present at the start (so no framing
     * ambiguity), both routes must agree on MakerNote presence/count.
     * Only assert when the input begins with the EXIF header, which is
     * exactly the shape of the PoC, to avoid false positives from the
     * loader's JPEG-marker scanning producing a different byte window. */
    if (size >= 6 && memcmp(data, "Exif\0", 5) == 0 && data[5] == 0) {
        if (loader_count >= 0 && direct_count >= 0 &&
            loader_count != direct_count) {
            fprintf(stderr,
                    "[oracle:route-divergence] loader mnote count %d != direct mnote count %d\n",
                    loader_count, direct_count);
            std::abort();
        }
    }

    return 0;
}