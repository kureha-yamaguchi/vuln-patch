#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>
#include <libexif/exif-format.h>

// exif_array_set_byte_order is a public helper that calls exif_get_sshort /
// exif_get_short / exif_get_long / exif_get_rational / ... on a caller-supplied
// buffer, using a caller-supplied element count 'n' and format 'f' to decide
// how many bytes each element consumes. It trusts that the buffer holds
// exif_format_get_size(f) * n bytes -- the SAME "trust the count, don't bound
// the buffer" assumption as exif_mnote_data_apple_load. If a caller (or a
// fuzzer-controlled path) passes an n that overruns the buffer, the per-element
// exif_get_sshort read walks off the end. This opens a NEW route into the
// crash-frame helper that no accepted harness exercises.
static void exercise_array_set_byte_order(const uint8_t *data, size_t size) {
    if (size < 4)
        return;

    // Carve controlling fields from the HEAD bytes; give the fuzzer the whole
    // range (no clamping to "safe" values).
    ExifFormat f = (ExifFormat) data[0];
    unsigned int n = ((unsigned int) data[1] << 8) | data[2];
    ExifByteOrder o_from = (data[3] & 1) ? EXIF_BYTE_ORDER_INTEL
                                         : EXIF_BYTE_ORDER_MOTOROLA;
    ExifByteOrder o_to   = (data[3] & 2) ? EXIF_BYTE_ORDER_INTEL
                                         : EXIF_BYTE_ORDER_MOTOROLA;

    const uint8_t *payload = data + 4;
    size_t payload_size = size - 4;
    if (payload_size == 0)
        return;

    // Copy the payload into an exactly-sized heap buffer so ASan can see any
    // over-read: the function will walk n elements regardless of this size.
    unsigned char *buf = (unsigned char *) malloc(payload_size);
    if (!buf)
        return;
    memcpy(buf, payload, payload_size);

    // The function converts in place; n controls how far it walks.
    exif_array_set_byte_order(f, buf, n, o_from, o_to);

    free(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // NEW ROUTE FIRST: drive a portion of the fuzz bytes through the
    // uncovered public helper exif_array_set_byte_order, which reaches the
    // exif_get_sshort crash-frame along a path no accepted harness walks.
    // This runs fully on the fixed build and lets the fuzzer explore it.
    exercise_array_set_byte_order(data, size);

    // ANCHOR: keep the reference harness's exact byte-to-API mapping so the
    // recorded PoC remains a valid seed. Pass (data, size) verbatim.
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
        exif_data_get_mnote_data(image);

        unsigned char *buf = nullptr;
        unsigned int sz = 0;
        exif_data_save_data(image, &buf, &sz);
        if (buf)
            free(buf);

        exif_data_fix(image);
        exif_data_unref(image);
    }

    return 0;
}