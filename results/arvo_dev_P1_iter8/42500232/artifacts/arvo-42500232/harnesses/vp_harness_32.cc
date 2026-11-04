#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>
#include <libexif/exif-format.h>

// Exercise exif_array_set_byte_order with a CORRECTLY sized buffer, as a
// metamorphic oracle on the shared byte-order primitives (exif_get_sshort /
// exif_get_short / exif_get_long / exif_get_rational ...), the same helpers the
// crash frame lives in. Round-trip: converting a buffer from INTEL to MOTOROLA
// and back to INTEL must yield the original bytes for any correct
// implementation of these read/write primitives.
static void byte_order_roundtrip_oracle(const uint8_t *data, size_t size) {
    if (size < 2) return;

    // Carve a format selector and an element count from the fuzz bytes.
    ExifFormat fmt;
    switch (data[0] % 8) {
        case 0: fmt = EXIF_FORMAT_SHORT;     break;
        case 1: fmt = EXIF_FORMAT_SSHORT;    break;
        case 2: fmt = EXIF_FORMAT_LONG;      break;
        case 3: fmt = EXIF_FORMAT_SLONG;     break;
        case 4: fmt = EXIF_FORMAT_RATIONAL;  break;
        case 5: fmt = EXIF_FORMAT_SRATIONAL; break;
        case 6: fmt = EXIF_FORMAT_SHORT;     break;
        default: fmt = EXIF_FORMAT_LONG;     break;
    }

    unsigned char elsize = exif_format_get_size(fmt);
    if (elsize == 0) return;

    // Number of elements, bounded so the buffer stays small and the total
    // size matches EXACTLY what the helper's contract requires.
    unsigned int n = (unsigned int)data[1];
    if (n == 0) return;
    // Cap element count so elsize * n stays well within a modest buffer and
    // never overflows; this keeps the harness itself safe.
    unsigned int max_n = 256u / elsize;
    if (max_n == 0) return;
    if (n > max_n) n = max_n;

    size_t need = (size_t)elsize * (size_t)n;

    // Build the working buffer from the remaining payload (pad with zeros).
    unsigned char *orig = (unsigned char *)malloc(need);
    unsigned char *work = (unsigned char *)malloc(need);
    if (!orig || !work) {
        free(orig);
        free(work);
        return;
    }

    const uint8_t *payload = data + 2;
    size_t avail = size - 2;
    for (size_t i = 0; i < need; i++) {
        orig[i] = (i < avail) ? payload[i] : 0;
    }
    memcpy(work, orig, need);

    // INTEL -> MOTOROLA
    exif_array_set_byte_order(fmt, work, n,
                              EXIF_BYTE_ORDER_INTEL, EXIF_BYTE_ORDER_MOTOROLA);
    // MOTOROLA -> INTEL  (should restore original bytes)
    exif_array_set_byte_order(fmt, work, n,
                              EXIF_BYTE_ORDER_MOTOROLA, EXIF_BYTE_ORDER_INTEL);

    if (memcmp(work, orig, need) != 0) {
        fprintf(stderr,
                "[oracle:byte_order_roundtrip] II->MM->II did not restore "
                "original bytes (fmt=%d n=%u elsize=%u)\n",
                (int)fmt, n, (unsigned)elsize);
        std::abort();
    }

    // Also verify identity conversion is a no-op.
    memcpy(work, orig, need);
    exif_array_set_byte_order(fmt, work, n,
                              EXIF_BYTE_ORDER_INTEL, EXIF_BYTE_ORDER_INTEL);
    if (memcmp(work, orig, need) != 0) {
        fprintf(stderr,
                "[oracle:byte_order_identity] identity conversion mutated "
                "bytes (fmt=%d n=%u elsize=%u)\n",
                (int)fmt, n, (unsigned)elsize);
        std::abort();
    }

    free(orig);
    free(work);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // New route first: drive the fuzz bytes through exif_array_set_byte_order
    // (a public entry point no accepted harness calls) with a buffer sized
    // exactly to the helper's contract, and check byte-order round-trip.
    // This exercises the shared exif_get_*/set-byte-order primitives — the same
    // family the crash frame belongs to — without reproducing the known crash.
    byte_order_roundtrip_oracle(data, size);

    // Anchor: feed the PoC bytes to the API exactly as the reference harness
    // does, so the recorded PoC still drives the original parse path and the
    // fuzzer keeps the seed valid. On the fixed build this runs to completion
    // and lets the fuzzer explore from the oracle route above.
    ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
    if (image) {
        exif_data_unref(image);
    }

    return 0;
}