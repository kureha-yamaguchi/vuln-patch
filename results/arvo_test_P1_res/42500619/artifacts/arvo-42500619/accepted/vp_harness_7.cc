#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Walk the mnote entries to force the library to touch the data it loaded. */
static void mnote_walk(ExifData *data) {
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

    /*
     * NEW ROUTE: reach interpret_maker_note / exif_mnote_data_apple_load
     * through the ExifLoader streaming path (exif_loader_write +
     * exif_loader_get_data) rather than through exif_data_new_from_data.
     *
     * The loader reconstructs the EXIF buffer internally and then calls
     * exif_data_load_data on it, so the same (data,size) bytes drive the
     * same parsed state into the Apple MakerNote loader - but via a caller
     * (exif_loader_get_data) that no accepted harness exercises, and with
     * the data arriving in arbitrary-sized chunks decided by the fuzzer.
     */

    ExifLoader *loader = exif_loader_new();
    if (!loader)
        return 0;

    /*
     * Carve a chunk size from the first byte so the fuzzer can explore
     * different fragmentations of the same payload through the loader's
     * incremental write path. A chunk size of 0 means "feed it all at once".
     */
    size_t chunk = (size_t)data[0];
    if (chunk == 0)
        chunk = size;

    size_t pos = 0;
    while (pos < size) {
        size_t n = size - pos;
        if (n > chunk)
            n = chunk;
        /* exif_loader_write returns 1 while it wants more data. */
        exif_loader_write(loader, const_cast<unsigned char *>(data + pos), (unsigned int)n);
        pos += n;
    }

    /* This drives exif_data_load_data -> interpret_maker_note ->
     * exif_mnote_data_apple_load along the loader route. */
    ExifData *ed = exif_loader_get_data(loader);

    if (ed) {
        /* Touch the loaded MakerNote data (the region allocated/sized by
         * the vulnerable apple loader). */
        mnote_walk(ed);

        /*
         * Secondary route into the same region from the SAME parsed bytes:
         * re-run the raw load path directly on the input. On a fixed build
         * (where the original crash is gone) this gives the fuzzer a second
         * independent entry into interpret_maker_note to mutate around.
         */
        ExifData *ed2 = exif_data_new_from_data(data, (unsigned int)size);
        if (ed2) {
            mnote_walk(ed2);

            /*
             * Metamorphic oracle: both the loader path and the direct path
             * parse the identical bytes, so the number of MakerNote entries
             * they recover must agree. A mismatch means one route reconstructed
             * or sized the Apple MakerNote differently from the other - exactly
             * the kind of offset/count divergence at the heart of this bug.
             */
            ExifMnoteData *m1 = exif_data_get_mnote_data(ed);
            ExifMnoteData *m2 = exif_data_get_mnote_data(ed2);
            if (m1 && m2) {
                int c1 = exif_mnote_data_count(m1);
                int c2 = exif_mnote_data_count(m2);
                if (c1 != c2) {
                    fprintf(stderr,
                            "[oracle:mnote-count-route-mismatch] loader=%d direct=%d\n",
                            c1, c2);
                    std::abort();
                }
            } else if ((m1 != nullptr) != (m2 != nullptr)) {
                fprintf(stderr,
                        "[oracle:mnote-presence-route-mismatch] loader=%p direct=%p\n",
                        (void *)m1, (void *)m2);
                std::abort();
            }

            exif_data_unref(ed2);
        }

        exif_data_unref(ed);
    }

    exif_loader_unref(loader);
    return 0;
}