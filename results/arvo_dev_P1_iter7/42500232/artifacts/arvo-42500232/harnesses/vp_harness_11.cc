#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H8: drive the SAME EXIF/Apple MakerNote content through the streaming
 * loader path (exif_loader_write / exif_loader_get_data) instead of
 * exif_data_new_from_data. This reaches exif_data_load_data ->
 * interpret_maker_note -> exif_mnote_data_apple_load -> exif_get_short
 * via a public entry point no accepted harness drives to completion for
 * this region (exif_loader_get_data is in the 'not yet exercised' set as a
 * route-in).
 *
 * The loader's own small-buffer / byte-count state machine adds its own
 * length assumptions on top of the shared offset/count trust bug, so the
 * fix (if placed only in the apple loader's tcount sanity check) may still
 * be reachable here along a path with different framing.
 *
 * We let the fuzzer own the whole byte stream (same bytes-to-API mapping as
 * the reference harness: raw bytes, no re-encoding) and additionally carve
 * a few leading bytes to decide how to SPLIT the stream into chunks, so the
 * chunked path of exif_loader_write (EL_SKIP_BYTES / small-buffer fill) is
 * exercised as well. The PoC remains a valid seed because splitting is
 * only a delivery detail; the parsed content is identical.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /*
     * Carve a chunking control byte from the front of the input. We do NOT
     * clamp the controlling EXIF/MakerNote fields -- those live deeper in
     * the payload and the fuzzer owns them fully. The chunk byte only
     * controls the DELIVERY of the (unchanged) bytes to the loader so we
     * exercise its streaming state machine. We still feed the full original
     * (data, size) buffer unchanged as the byte stream.
     */
    unsigned chunk_ctrl = data[0];

    /* Choose a chunk size in [1 .. size]. */
    size_t chunk = (size_t)chunk_ctrl + 1;
    if (chunk > size)
        chunk = size;

    ExifLoader *loader = exif_loader_new();
    if (!loader)
        return 0;

    /*
     * Feed the ENTIRE input stream (including the leading control byte) to
     * the loader, split into chunks. exif_loader_write takes a non-const
     * buffer, so copy into a mutable heap buffer. This keeps the PoC bytes
     * intact as the parsed stream.
     */
    unsigned char *mut = (unsigned char *)malloc(size);
    if (!mut) {
        exif_loader_unref(loader);
        return 0;
    }
    memcpy(mut, data, size);

    size_t off = 0;
    while (off < size) {
        size_t this_len = size - off;
        if (this_len > chunk)
            this_len = chunk;
        /* Returns 0 when the loader considers itself done; keep feeding
         * regardless so the full stream is delivered and re-entrant writes
         * are exercised. */
        exif_loader_write(loader, mut + off, (unsigned int)this_len);
        off += this_len;
    }

    /*
     * Trigger the parse: exif_loader_get_data -> exif_data_load_data ->
     * interpret_maker_note -> exif_mnote_data_apple_load.
     */
    ExifData *ed = exif_loader_get_data(loader);

    if (ed) {
        /* Exercise MakerNote value interpretation on whatever got loaded,
         * so post-load sibling paths run on the fixed build. */
        ExifMnoteData *mn = exif_data_get_mnote_data(ed);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char buf[1024];
                exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
            }
        }
        exif_data_fix(ed);
        exif_data_unref(ed);
    }

    exif_loader_unref(loader);
    free(mut);
    return 0;
}