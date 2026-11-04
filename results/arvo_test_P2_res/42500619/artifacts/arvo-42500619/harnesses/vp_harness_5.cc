#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- NEW ROUTE: feed the same PoC bytes through the incremental
       ExifLoader state machine in small chunks, rather than as one
       exif_data_new_from_data() call. This drives exif_loader_write()
       repeatedly (re-entrant accumulation) before reaching
       exif_data_load_data() -> interpret_maker_note() ->
       exif_mnote_data_apple_load(). ---- */
    ExifLoader *loader = exif_loader_new();
    if (!loader)
        return 0;

    /* Chunk size derived from the first input byte so the fuzzer can
       vary the write granularity (1..64 bytes), exercising different
       buffering boundaries in the loader. */
    size_t chunk = (size_t)(data[0] % 64) + 1;
    size_t off = 0;
    while (off < size) {
        size_t n = size - off;
        if (n > chunk)
            n = chunk;
        /* exif_loader_write returns 0 when it has all it needs */
        if (exif_loader_write(loader, (unsigned char *)(data + off), (unsigned int)n) == 0)
            break;
        off += n;
    }

    ExifData *image = exif_loader_get_data(loader);
    exif_loader_unref(loader);

    if (image) {
        /* Reach the MakerNote (Apple) data parsed during load. */
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        int count_a = -1;
        if (mn) {
            count_a = exif_mnote_data_count(mn);

            /* Oracle: a valid implementation never reports a negative
               tag count. */
            if (count_a < 0) {
                fprintf(stderr, "[oracle:mnote_count_negative] count=%d\n", count_a);
                std::abort();
            }

            /* Walk the entries, forcing the value-extraction path that
               reads the (possibly over-long) tag data buffers. */
            for (int i = 0; i < count_a; ++i) {
                char buf[1024];
                exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
            }
        }

        /* ---- Re-entrant / byte-order perturbation route ----
           Flip the ExifData byte order and re-drive a second parse of
           the SAME bytes through exif_data_load_data(), which re-enters
           interpret_maker_note() -> exif_mnote_data_apple_load() with a
           freshly-set order/offset, a path the single-shot harness never
           takes. */
        ExifByteOrder order = exif_data_get_byte_order(image);
        ExifByteOrder flipped =
            (order == EXIF_BYTE_ORDER_INTEL) ? EXIF_BYTE_ORDER_MOTOROLA
                                             : EXIF_BYTE_ORDER_INTEL;
        exif_data_set_byte_order(image, flipped);

        ExifData *image2 = exif_data_new();
        if (image2) {
            exif_data_set_byte_order(image2, flipped);
            exif_data_load_data(image2, (const unsigned char *)data,
                                (unsigned int)size);

            ExifMnoteData *mn2 = exif_data_get_mnote_data(image2);
            if (mn2) {
                int count_b = exif_mnote_data_count(mn2);
                if (count_b < 0) {
                    fprintf(stderr, "[oracle:mnote_count_negative2] count=%d\n",
                            count_b);
                    std::abort();
                }
                for (int i = 0; i < count_b; ++i) {
                    char buf[1024];
                    exif_mnote_data_get_value(mn2, i, buf, sizeof(buf));
                }
            }
            exif_data_fix(image2);
            exif_data_unref(image2);
        }

        exif_data_unref(image);
    }

    return 0;
}