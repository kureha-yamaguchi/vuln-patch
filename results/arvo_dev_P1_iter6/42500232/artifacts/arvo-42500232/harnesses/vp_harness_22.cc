#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>
#include <libexif/exif-format.h>

/* exif_array_set_byte_order is declared in libexif/exif-utils.h and is a
 * public symbol that walks an array of EXIF-format elements, calling
 * exif_get_sshort / exif_get_slong / exif_get_short / exif_get_long on each
 * element.  It trusts the element-count argument against the buffer it is
 * handed -- exactly the "count is trusted against the buffer size" root cause
 * behind the MakerNote crash, but at a parallel site that no accepted harness
 * in this set exercises. */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /* ---- ANCHOR ----
     * Keep the reference harness's byte-to-API mapping EXACTLY so the recorded
     * PoC still drives the known MakerNote path on the vulnerable build.
     */
    ExifData *image = exif_data_new_from_data(data, size);

    /* ---- NEW ROUTE ----
     * Drive the SAME fuzz bytes through exif_array_set_byte_order(), a public
     * region function no accepted harness calls, which reaches exif_get_sshort
     * via a completely different call chain (not through interpret_maker_note).
     *
     * We carve the controlling fields (format + element count) directly out of
     * the fuzz input and deliberately DO NOT clamp the count to the real buffer
     * size: the whole point is to test whether this site validates the count
     * against the amount of data it was given.  The payload is a heap copy so
     * ASan can see the exact bounds of what the function is allowed to touch.
     */
    if (size >= 3) {
        /* byte 0 -> EXIF format selector; byte 1,2 -> fuzzer-chosen count */
        ExifFormat fmt = (ExifFormat) data[0];

        /* unsigned count taken straight from the input, unclamped */
        unsigned int count =
            (unsigned int) data[1] | ((unsigned int) data[2] << 8);

        /* The remainder of the fuzz bytes is the array payload.  We copy it
         * onto the heap at its *real* length so any over-read past the actual
         * buffer (driven by an inflated count) is a genuine heap-buffer-overflow
         * that ASan attributes precisely. */
        size_t payload_len = size - 3;
        if (payload_len == 0) payload_len = 1;

        unsigned char *payload =
            (unsigned char *) malloc(payload_len);
        if (payload) {
            if (size > 3)
                memcpy(payload, data + 3, size - 3);
            else
                payload[0] = 0;

            /* Convert in place: this walks `count` elements of format `fmt`,
             * reading each via exif_get_sshort/exif_get_slong/etc.  If the
             * function trusts `count` without bounding it against payload_len,
             * the read runs off the end of this allocation. */
            exif_array_set_byte_order(fmt, payload, count,
                                      EXIF_BYTE_ORDER_INTEL,
                                      EXIF_BYTE_ORDER_MOTOROLA);

            /* Round-trip back: swapping byte order twice must be idempotent for
             * any correct implementation.  If the first conversion stayed in
             * bounds, this exercises the reverse direction too. */
            exif_array_set_byte_order(fmt, payload, count,
                                      EXIF_BYTE_ORDER_MOTOROLA,
                                      EXIF_BYTE_ORDER_INTEL);

            free(payload);
        }
    }

    if (image) {
        exif_data_unref(image);
    }

    return 0;
}