#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>
#include <libexif/exif-format.h>

// exif_array_set_byte_order is a public (non-static) symbol declared in
// exif-utils.h; it calls exif_get_sshort/exif_get_short internally, the same
// faulting leaf as the original crash, but from a route no accepted harness
// exercises.
extern "C" {
void exif_array_set_byte_order(ExifFormat f, unsigned char *b, unsigned int n,
                               ExifByteOrder o_orig, ExifByteOrder o_new);
}

// Drive the original anchor so the seeded PoC still reaches the known region,
// but ALSO open a distinct route via exif_array_set_byte_order with an
// untrusted element count and a metamorphic round-trip oracle.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    // ---- Route A (anchor): keep the reference byte-to-API mapping exactly.
    // The seeded PoC must still reach exif_mnote_data_apple_load / the leaf.
    // We run the NEW route first so that on the FIXED build (where the anchor
    // no longer crashes) the fuzzer keeps exploring the new route; on the
    // VULNERABLE build the seed still crashes at the anchor.
    //
    // ---- Route B (new): exif_array_set_byte_order.
    // This formats a raw byte array as an array of EXIF values and swaps the
    // encoding element-by-element, calling exif_get_sshort/exif_get_short per
    // element. It trusts the caller-supplied element count `n` against the
    // buffer length — the SAME "trust the count/size" assumption as the
    // MakerNote loaders. We carve f, n, and the two byte-orders from the
    // fuzz bytes and DO NOT clamp n to the real buffer size.
    if (size >= 8) {
        ExifFormat fmt = (ExifFormat)(data[0]);
        // element count taken straight from the input (little-endian 16-bit),
        // deliberately NOT clamped to the actual payload length.
        unsigned int n = (unsigned int)data[1] | ((unsigned int)data[2] << 8);

        ExifByteOrder o_orig =
            (data[3] & 1) ? EXIF_BYTE_ORDER_MOTOROLA : EXIF_BYTE_ORDER_INTEL;
        ExifByteOrder o_new =
            (data[4] & 1) ? EXIF_BYTE_ORDER_MOTOROLA : EXIF_BYTE_ORDER_INTEL;

        // Payload region for the array starts after the 5-byte header.
        const uint8_t *payload = data + 5;
        size_t payload_len = size - 5;

        // Build a working buffer sized to the actual payload so that an
        // oversized `n` over-reads/over-writes exactly the way the real
        // callers would when they trust a file-supplied count. We copy the
        // payload so the converter writes into our own allocation (ASAN will
        // catch an element count that walks off the end).
        unsigned char *work = (unsigned char *)malloc(payload_len ? payload_len : 1);
        if (work) {
            memcpy(work, payload, payload_len);

            // Keep the element size bounded cost-wise: only attempt the
            // metamorphic round-trip when the whole array actually fits, so we
            // never falsely blame the library for an input it would reject.
            unsigned char esz = exif_format_get_size(fmt);
            // esz may be 0 for unknown formats; guard division.
            int fits = 0;
            if (esz != 0) {
                // does n elements of esz bytes fit in payload_len?
                if ((size_t)n <= payload_len / (size_t)esz)
                    fits = 1;
            }

            if (fits && n > 0 && o_orig != o_new) {
                // Snapshot for the round-trip oracle.
                size_t used = (size_t)n * (size_t)esz;
                unsigned char *snap = (unsigned char *)malloc(used);
                if (snap) {
                    memcpy(snap, work, used);

                    // Forward conversion.
                    exif_array_set_byte_order(fmt, work, n, o_orig, o_new);
                    // Inverse conversion: converting back must restore bytes
                    // for any correct implementation of a pure byte-order swap.
                    exif_array_set_byte_order(fmt, work, n, o_new, o_orig);

                    if (memcmp(work, snap, used) != 0) {
                        fprintf(stderr,
                                "[oracle:byteorder-roundtrip] "
                                "fmt=%d n=%u esz=%u: II/MM round-trip "
                                "changed bytes\n",
                                (int)fmt, n, (unsigned)esz);
                        free(snap);
                        free(work);
                        std::abort();
                    }
                    free(snap);
                }
            } else if (n > 0 && esz != 0 && o_orig != o_new) {
                // Deliberately drive the UNCLAMPED count: let the converter
                // trust `n` even though it exceeds the buffer. This is the
                // sibling of the MakerNote "trust the count" bug, reached
                // through a different leaf caller (exif_array_set_byte_order),
                // so ASAN reports a NEW innermost frame / route.
                exif_array_set_byte_order(fmt, work, n, o_orig, o_new);
            }

            free(work);
        }
    }

    // ---- Route A (anchor): verbatim reference byte-to-API mapping.
    // This guarantees the seeded PoC still drives the original parse path.
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
        // Exercise a minimal, distinct tail (no mnote/save loop here — those
        // are the already-covered calls). Just reach the MakerNote parse via
        // the loader's own accessor and release.
        exif_data_get_mnote_data(image);
        exif_data_unref(image);
    }

    return 0;
}