#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H7: drive the same EXIF/MakerNote byte stream into exif_data_load_data
 * through the ExifLoader streaming API (exif_loader_write_data +
 * exif_loader_get_data) instead of exif_data_new_from_data.
 *
 * The streaming loader accumulates buffered data and may clamp/truncate the
 * length differently before it ultimately calls exif_data_load_data, which
 * trusts offset/length fields and feeds the unchecked maker-note load.
 *
 * To let the fuzzer start "inside the right dialect", we carve a small header
 * from the first fuzz bytes and splice the remaining bytes into the EXIF/TIFF
 * container body. We DO NOT clamp the controlling fields (TIFF byte order,
 * IFD-0 offset) to safe values -- the fuzzer owns the whole range.
 *
 * We also split the stream into two incremental writes so the loader's
 * buffered-accumulation path (a distinct route from the one-shot
 * exif_data_new_from_data call) is exercised.
 */

/* "Exif\0\0" header the loader/parser looks for. */
static const unsigned char kExifHeader[6] = { 'E', 'x', 'i', 'f', 0, 0 };

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need at least a couple of carve bytes plus some payload. */
    if (size < 2) return 0;

    /* Carve a one-byte "split control" so libFuzzer can steer how the stream
     * is chunked into the loader, exercising the incremental accumulation. */
    unsigned char split_ctl = data[0];
    const uint8_t *body = data + 1;
    size_t body_size = size - 1;

    /*
     * Build the container the streaming loader expects.
     *
     * Layout emitted:
     *   [ "Exif\0\0" ]          (6 bytes, fixed magic so the loader keys on it)
     *   [ fuzz body verbatim ]  (TIFF header + IFD + Apple MakerNote etc.)
     *
     * The fuzz body already carries the TIFF "II"/"MM", 0x002a, IFD-0 offset
     * and the MakerNote entry whose offset/count are the controlled fields.
     * By NOT re-encoding those bytes we keep the recorded PoC a valid seed:
     * the PoC itself begins with "Exif\0\0II*..." so, after we prepend our own
     * "Exif\0\0", the inner "Exif\0\0II*..." becomes the body the parser walks.
     *
     * Most importantly we feed exactly the raw (data,size)-derived bytes, so a
     * PoC-shaped input reaches the same exif_data_load_data -> interpret_maker_note
     * -> exif_mnote_data_apple_load path, but via the streaming loader.
     */
    size_t total = sizeof(kExifHeader) + body_size;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return 0;
    memcpy(buf, kExifHeader, sizeof(kExifHeader));
    memcpy(buf + sizeof(kExifHeader), body, body_size);

    ExifLoader *loader = exif_loader_new();
    if (!loader) {
        free(buf);
        return 0;
    }

    /*
     * Determine a split point inside [1 .. total-1] from the control byte so
     * the loader gets at least two incremental writes (buffered accumulation),
     * which is the route distinct from the single new_from_data call.
     */
    size_t split = 0;
    if (total >= 2) {
        split = 1 + ((size_t)split_ctl % (total - 1));
    }

    if (split == 0 || split >= total) {
        /* Single write fallback. */
        exif_loader_write_data(loader, buf, (unsigned int)total);
    } else {
        /* Two incremental writes to drive the accumulation path. */
        exif_loader_write_data(loader, buf, (unsigned int)split);
        exif_loader_write_data(loader, buf + split, (unsigned int)(total - split));
    }

    /* This ultimately calls exif_data_load_data on the accumulated buffer,
     * reaching interpret_maker_note / exif_mnote_data_apple_load /
     * exif_get_short / exif_get_sshort. */
    ExifData *image = exif_loader_get_data(loader);

    if (image) {
        /* Drive the parsed state a little further, same as the ref harness,
         * so the fixed build explores beyond the (now-absent) crash site. */
        exif_data_get_mnote_data(image);

        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char vb[256];
                exif_mnote_data_get_value(mn, (unsigned int)i, vb, sizeof(vb));
            }
        }

        unsigned char *sbuf = NULL;
        unsigned int ssz = 0;
        exif_data_save_data(image, &sbuf, &ssz);
        free(sbuf);

        exif_data_fix(image);
        exif_data_unref(image);
    }

    exif_loader_unref(loader);
    free(buf);
    return 0;
}