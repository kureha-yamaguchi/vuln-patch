#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Walk the maker-note entries, forcing the Apple loader's parsed state to be
 * exercised through the value extraction path as well. */
static void poke_mnote(ExifData *data) {
    if (!data) return;
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (!mn) return;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
        char buf[256];
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- Route A: the alternate entry point via the streaming loader. ----
     * exif_loader_write() -> ... -> exif_loader_get_data() ->
     * exif_data_load_data() -> interpret_maker_note() ->
     * exif_mnote_data_load() -> exif_mnote_data_apple_load().
     * No accepted harness drives the touched region through the loader AND
     * then compares it to the direct path. We feed the fuzzed bytes in two
     * chunks to exercise the loader's incremental buffering, a code path the
     * single-shot exif_data_new_from_data() never hits. */
    ExifLoader *loader = exif_loader_new();
    ExifData *via_loader = NULL;
    if (loader) {
        /* Split the payload so the loader has to reassemble across writes. */
        size_t half = size / 2;
        if (half > 0)
            exif_loader_write(loader, (unsigned char *)data, (unsigned int)half);
        if (size - half > 0)
            exif_loader_write(loader, (unsigned char *)(data + half),
                              (unsigned int)(size - half));
        via_loader = exif_loader_get_data(loader);
        if (via_loader)
            poke_mnote(via_loader);
    }

    /* ---- Route B: the anchored direct path (keeps the PoC's byte mapping). ----
     * This reproduces the known crash site on the vulnerable build and, on the
     * fixed build, lets the fuzzer explore from here. */
    ExifData *direct = exif_data_new_from_data(data, (unsigned int)size);
    if (direct) {
        exif_data_get_mnote_data(direct);
        poke_mnote(direct);
        exif_data_fix(direct);
    }

    /* ---- Metamorphic oracle ----
     * Both routes consume the same leading EXIF content, so when both succeed
     * in identifying a maker note, the number of maker-note entries parsed must
     * agree. A fix that quietly drops/alters entries on one path but not the
     * other (e.g. a size check applied inconsistently) would diverge here even
     * without a crash. Guard against the inputs where one route simply rejected
     * the data (no mnote) to avoid false positives. */
    if (via_loader && direct) {
        ExifMnoteData *mn_a = exif_data_get_mnote_data(via_loader);
        ExifMnoteData *mn_b = exif_data_get_mnote_data(direct);
        if (mn_a && mn_b) {
            int ca = exif_mnote_data_count(mn_a);
            int cb = exif_mnote_data_count(mn_b);
            if (ca != cb) {
                fprintf(stderr,
                        "[oracle:mnote_count] loader=%d direct=%d disagree\n",
                        ca, cb);
                std::abort();
            }
            /* Deeper: for each shared index, the resolved value string length
             * must match, since both derive from the identical maker-note
             * payload. A diverging dofs/dsize interpretation would surface
             * here. */
            int n = ca < cb ? ca : cb;
            for (int i = 0; i < n; ++i) {
                char ba[256], bb[256];
                ba[0] = bb[0] = 0;
                exif_mnote_data_get_value(mn_a, i, ba, sizeof(ba));
                exif_mnote_data_get_value(mn_b, i, bb, sizeof(bb));
                if (std::strcmp(ba, bb) != 0) {
                    fprintf(stderr,
                            "[oracle:mnote_value] index %d differs between "
                            "loader and direct parse\n", i);
                    std::abort();
                }
            }
        }
    }

    if (direct)
        exif_data_unref(direct);
    if (loader)
        exif_loader_unref(loader); /* also releases via_loader's reference */

    return 0;
}