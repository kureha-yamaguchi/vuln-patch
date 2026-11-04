#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H8: reach exif_data_load_data -> interpret_maker_note -> exif_mnote_data_load
 * -> exif_mnote_data_apple_load via the STREAMING loader entry point
 * (exif_loader_write chunked + exif_loader_get_data), instead of
 * exif_data_new_from_data.
 *
 * To add new evidence we also run a metamorphic oracle:
 *   - parse the SAME bytes two ways (streaming loader vs. direct
 *     exif_data_new_from_data)
 *   - any correct implementation must agree on the parsed byte order,
 *     because byte order is a deterministic function of the input bytes.
 * A disagreement would reveal state the loader state-machine corrupts
 * that the fix for the offset/count bug would also need to cover.
 *
 * We deliberately do NOT drive the post-load value formatter
 * (exif_mnote_data_get_value / exif_entry_get_value) to avoid the
 * unrelated exif_get_slong over-read in mnote_apple_entry_get_value.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- Route 1: streaming loader, chunked feed ------------------------- */
    /* The first byte of the fuzz input decides the chunk size so the fuzzer
       can exercise the loader's small-buffer / state-machine boundaries.
       The remaining bytes are the EXIF payload, fed VERBATIM (same bytes
       the reference harness passes whole to exif_data_new_from_data). */
    unsigned int chunk = (unsigned int)data[0];
    if (chunk == 0)
        chunk = 1;

    const unsigned char *payload = data;      /* feed ALL bytes, no prefix drop */
    unsigned int payload_len = (unsigned int)size;

    ExifLoader *loader = exif_loader_new();
    if (!loader)
        return 0;

    unsigned int off = 0;
    while (off < payload_len) {
        unsigned int n = payload_len - off;
        if (n > chunk)
            n = chunk;
        /* exif_loader_write takes non-const buf; copy the slice. */
        unsigned char *tmp = (unsigned char *)malloc(n ? n : 1);
        if (!tmp)
            break;
        memcpy(tmp, payload + off, n);
        unsigned char cont = exif_loader_write(loader, tmp, n);
        free(tmp);
        off += n;
        if (!cont)
            break;
    }

    /* This ultimately calls exif_data_load_data -> interpret_maker_note ->
       exif_mnote_data_apple_load for Apple-dialect MakerNotes. */
    ExifData *loaded = exif_loader_get_data(loader);

    ExifByteOrder loader_order = EXIF_BYTE_ORDER_INTEL;
    int have_loader_order = 0;
    if (loaded) {
        loader_order = exif_data_get_byte_order(loaded);
        have_loader_order = 1;
    }

    /* ---- Route 2: direct parse of the identical bytes (metamorphic ref) -- */
    ExifData *direct = exif_data_new_from_data(data, (unsigned int)size);

    if (direct && have_loader_order) {
        ExifByteOrder direct_order = exif_data_get_byte_order(direct);
        if (direct_order != loader_order) {
            fprintf(stderr,
                    "[oracle:byteorder_mismatch] loader=%d direct=%d\n",
                    (int)loader_order, (int)direct_order);
            std::abort();
        }
    }

    /* Teardown. loader owns `loaded`; unref the loader (not `loaded`). */
    if (direct)
        exif_data_unref(direct);
    exif_loader_unref(loader);

    return 0;
}