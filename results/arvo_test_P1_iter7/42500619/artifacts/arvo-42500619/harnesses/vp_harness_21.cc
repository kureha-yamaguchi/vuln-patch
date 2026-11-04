#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H7 route: exif_data_load_data via exif_loader_get_data().
 *
 * The accepted set reaches the MakerNote loaders through
 * exif_data_new_from_data(). This harness opens a DIFFERENT public
 * entry point into the same region: it feeds the identical PoC bytes
 * through the incremental ExifLoader API (exif_loader_new /
 * exif_loader_write / exif_loader_get_data), which also ends in
 * exif_data_load_data -> interpret_maker_note -> exif_mnote_data_load
 * -> exif_mnote_data_apple_load, but along a route that establishes
 * offset_mnote from a buffer assembled incrementally by the loader.
 *
 * To make the loader accept the EXIF/TIFF container directly (the PoC
 * starts with the "Exif\0\0" header, not a JPEG stream), we wrap the
 * fuzz bytes in a minimal JPEG APP1 container so the loader's JPEG
 * state machine extracts the EXIF segment and parses it. The bytes
 * that control d->offset (the MakerNote entry offset in the IFD) are
 * owned entirely by the fuzzer: we splice the fuzz input verbatim as
 * the APP1 payload.
 *
 * We additionally run an oracle: parse the same bytes via BOTH the
 * loader route and the direct exif_data_new_from_data route. Both are
 * real library entry points over identical bytes; if one yields a
 * MakerNote and the other does not (parsed-state divergence between
 * two public paths that must agree), that is a correctness signal the
 * sanitizer cannot see.
 */

static int mnote_present_and_walk(ExifData *image) {
    if (!image) return 0;
    int present = 0;
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        if (num > 0) present = 1;
        for (int i = 0; i < num; ++i) {
            char buf[256];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        }
    }
    return present;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    if (size > 0xff00) size = 0xff00; /* keep APP1 length representable */

    /*
     * Route A (NEW): incremental ExifLoader.
     *
     * Build a tiny JPEG: SOI (FFD8) + APP1 (FFE1) + 2-byte length +
     * fuzz payload. The APP1 length field counts the length bytes plus
     * payload. The loader reads this and feeds the EXIF segment into
     * exif_data_load_data for us. The fuzz payload (which, for the
     * recorded PoC, begins with "Exif\0\0II*\0...") becomes the APP1
     * body unchanged, so the PoC's offset/count fields flow straight
     * into the MakerNote offset logic.
     */
    {
        unsigned int payload_len = (unsigned int)size;
        unsigned int app1_field = payload_len + 2; /* +2 length bytes */

        size_t total = 4 + 2 + payload_len; /* SOI + marker + len + payload */
        unsigned char *jpeg = (unsigned char *)malloc(total);
        if (jpeg) {
            size_t p = 0;
            jpeg[p++] = 0xff; jpeg[p++] = 0xd8;             /* SOI */
            jpeg[p++] = 0xff; jpeg[p++] = 0xe1;             /* APP1 */
            jpeg[p++] = (unsigned char)((app1_field >> 8) & 0xff);
            jpeg[p++] = (unsigned char)(app1_field & 0xff);
            memcpy(jpeg + p, data, payload_len);
            p += payload_len;

            ExifLoader *loader = exif_loader_new();
            if (loader) {
                exif_loader_write(loader, jpeg, (unsigned int)p);
                ExifData *limage = exif_loader_get_data(loader);
                int loader_has_mnote = 0;
                if (limage) {
                    loader_has_mnote = mnote_present_and_walk(limage);
                    exif_data_unref(limage);
                }
                exif_loader_unref(loader);

                /*
                 * Route B: direct parse of the RAW fuzz bytes (same
                 * mapping as the reference harness, so the PoC anchors
                 * here too). This drives the known path AFTER the new
                 * loader route has already run, so on the fixed build
                 * the loader route gets fully explored first.
                 */
                ExifData *dimage = exif_data_new_from_data(data, (unsigned int)size);
                int direct_has_mnote = 0;
                if (dimage) {
                    direct_has_mnote = mnote_present_and_walk(dimage);
                    exif_data_fix(dimage);
                    exif_data_unref(dimage);
                }

                /*
                 * Oracle: two public entry points over identical EXIF
                 * bytes. Route A embeds the same bytes inside a trivial
                 * APP1 wrapper whose EXIF segment is byte-for-byte the
                 * Route B input, so a correct library must agree on
                 * whether a MakerNote was interpreted. (We only assert
                 * when the loader actually produced an ExifData, to
                 * avoid false positives from loader-level rejection of
                 * the synthetic container.)
                 */
                if (loader_has_mnote && !direct_has_mnote) {
                    fprintf(stderr,
                        "[oracle:mnote-route-divergence] loader interpreted a "
                        "MakerNote but direct parse did not over identical "
                        "EXIF bytes\n");
                    abort();
                }
            }
            free(jpeg);
        }
    }

    return 0;
}