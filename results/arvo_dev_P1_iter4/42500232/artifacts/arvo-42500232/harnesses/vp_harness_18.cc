#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H4-style route into the exif_get_sshort region, but opened through a
 * DIFFERENT public entry point than any accepted harness:
 *   exif_data_set_byte_order()  ->  exif_array_set_byte_order()  ->  exif_get_sshort()
 *
 * exif_array_set_byte_order is on the 'uncovered functions to steer toward'
 * list and is reached by walking every entry of a loaded ExifData and
 * re-reading its data buffer in a chosen byte order. Loaded entries carry
 * file-controlled (size, components, format) triples; converting the byte
 * order forces a per-element read of the entry data via exif_get_sshort /
 * exif_get_short / exif_get_long, a route the MakerNote-load path never takes.
 *
 * We keep the reference harness byte-to-API mapping for the main input: the
 * fuzz bytes are passed verbatim to exif_data_new_from_data(data, size), so
 * the recorded PoC remains a valid seed. The exploration (set_byte_order both
 * ways, re-save) runs around that anchor.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Anchor: feed the fuzz bytes to the loader exactly as the reference
       harness does (no prefix consumed, no re-encoding). */
    ExifData *image = exif_data_new_from_data(data, size);
    if (!image)
        return 0;

    /* Record the byte order the loader deduced from the TIFF header. */
    ExifByteOrder loaded = exif_data_get_byte_order(image);

    /* Carve a control byte from the tail of the input to decide which order
       to flip to first; give the fuzzer the full choice rather than clamping
       to a "safe" value. The flip drives exif_array_set_byte_order over every
       entry's data buffer, which re-reads the (file-controlled) entry data
       through exif_get_sshort along a path the MakerNote loader never uses. */
    unsigned char ctrl = data[size - 1];

    ExifByteOrder first = (ctrl & 1) ? EXIF_BYTE_ORDER_MOTOROLA
                                     : EXIF_BYTE_ORDER_INTEL;
    ExifByteOrder second = (first == EXIF_BYTE_ORDER_MOTOROLA)
                               ? EXIF_BYTE_ORDER_INTEL
                               : EXIF_BYTE_ORDER_MOTOROLA;

    /* Flip to the opposite of whatever was loaded first, then the other way:
       each call walks all contents/entries and converts in place via
       exif_array_set_byte_order -> exif_get_sshort. */
    exif_data_set_byte_order(image, first);
    exif_data_set_byte_order(image, second);

    /* Flip back to the originally-loaded order as well, re-exercising the
       conversion over any entries whose (components * format_size) exceeds
       their real allocation. */
    exif_data_set_byte_order(image, loaded);

    /* Metamorphic / idempotence oracle: setting the byte order twice in a row
       to the same value must be a no-op with respect to the reported byte
       order. Any correct implementation agrees here; a divergence would be a
       real state-consistency bug that no sanitizer would flag. */
    exif_data_set_byte_order(image, first);
    ExifByteOrder a = exif_data_get_byte_order(image);
    exif_data_set_byte_order(image, first);
    ExifByteOrder b = exif_data_get_byte_order(image);
    if (a != b) {
        fprintf(stderr,
                "[oracle:byte_order_idempotence] set(x) twice disagreed: "
                "%d vs %d\n", (int)a, (int)b);
        std::abort();
    }
    if (a != first) {
        fprintf(stderr,
                "[oracle:byte_order_setget] set(%d) then get() returned %d\n",
                (int)first, (int)a);
        std::abort();
    }

    /* After all the conversions, serialise once: exif_data_save_data must
       re-read every (now byte-swapped) entry, another pass through the
       utility readers on the converted buffers. */
    unsigned char *out = NULL;
    unsigned int out_sz = 0;
    exif_data_save_data(image, &out, &out_sz);
    free(out);

    exif_data_unref(image);
    return 0;
}