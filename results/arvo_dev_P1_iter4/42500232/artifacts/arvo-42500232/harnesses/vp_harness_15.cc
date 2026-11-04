#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>

/*
 * H4: exif_data_load_data reached through the JPEG-marker-scan branch
 * (APP1) rather than the raw "Exif" header branch.
 *
 * The reference harness feeds (data,size) directly to exif_data_new_from_data,
 * whose load function recognises the "Exif\0\0" prefix and takes the "header
 * at start" path.  Here we build a JPEG container in the harness:
 *
 *    0xFF 0xD8            SOI
 *    0xFF 0xE1            APP1 marker
 *    <len hi> <len lo>    APP1 length (fuzzer-controlled)
 *    "Exif\0\0"           EXIF header verified at offset 2 within APP1 body
 *    <fuzzed TIFF/IFD/MakerNote bytes>
 *
 * This forces exif_data_load_data through the marker-scan while()-loop,
 * exercising the alternate "ds = len - 2" computation before the same
 * unchecked offset/length trust reaches exif_get_short / exif_get_sshort
 * and (for Apple maker notes) exif_mnote_data_apple_load.
 *
 * The APP1 length field is carved from the fuzz input and handed to the
 * library WITHOUT clamping, so the fuzzer can drive len into the ds=len-2
 * underflow region.
 *
 * New route: we additionally stream the SAME constructed container through
 * the ExifLoader streaming entry points (exif_loader_write_file is not used;
 * we use exif_loader_write + exif_loader_get_data) which the reference
 * harness only touches via loader_get_data but here is fed the JPEG-wrapped
 * variant.  We also exercise exif_array_set_byte_order as an uncovered
 * route-in helper over the raw bytes to vary coverage.
 */

static ExifByteOrder other_order(ExifByteOrder o) {
    return (o == EXIF_BYTE_ORDER_INTEL) ? EXIF_BYTE_ORDER_MOTOROLA
                                        : EXIF_BYTE_ORDER_INTEL;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need at least: 2 control bytes for the APP1 length. */
    if (size < 3)
        return 0;

    /* Carve the APP1 length field from the first two fuzz bytes.
       Give libFuzzer the whole 16-bit range: do NOT clamp to a "safe"
       value, so the ds = len - 2 underflow path is reachable. */
    unsigned int app1_len = ((unsigned int)data[0] << 8) | (unsigned int)data[1];

    /* Remainder is the payload spliced after the Exif header. */
    const uint8_t *payload = data + 2;
    size_t payload_size = size - 2;

    /* Build: SOI, APP1, len(2), "Exif\0\0", payload. */
    static const uint8_t kExifHeader[6] = { 'E', 'x', 'i', 'f', 0x00, 0x00 };

    size_t hdr = 2 /*SOI*/ + 2 /*APP1 marker*/ + 2 /*len*/ + 6 /*Exif hdr*/;
    size_t total = hdr + payload_size;

    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf)
        return 0;

    size_t p = 0;
    buf[p++] = 0xFF; buf[p++] = 0xD8;              /* SOI  */
    buf[p++] = 0xFF; buf[p++] = 0xE1;              /* APP1 */
    buf[p++] = (uint8_t)((app1_len >> 8) & 0xFF);  /* length hi (fuzzed) */
    buf[p++] = (uint8_t)(app1_len & 0xFF);         /* length lo (fuzzed) */
    memcpy(buf + p, kExifHeader, 6); p += 6;       /* verified at APP1+2 */
    if (payload_size)
        memcpy(buf + p, payload, payload_size);
    /* p += payload_size; total consumed */

    /* --- Route 1: public data entry point through the marker-scan branch. --- */
    ExifData *image = exif_data_new_from_data(buf, (unsigned int)total);
    if (image) {
        /* Walk what the loader produced, matching the reference harness so
           mutations stay meaningful, then diverge below. */
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char vb[256];
                exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
            }
        }
        exif_data_fix(image);
        exif_data_unref(image);
    }

    /* --- Route 2: SAME JPEG-wrapped bytes through the streaming loader. ---
       exif_loader_get_data -> exif_data_load_data, a distinct public entry
       path that accumulates buffered data and may clamp/truncate ds
       differently before the same offset/length trust fires. */
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            exif_loader_write(loader, buf, (unsigned int)total);
            ExifData *ld = exif_loader_get_data(loader);
            if (ld) {
                ExifMnoteData *mn = exif_data_get_mnote_data(ld);
                if (mn) {
                    int num = exif_mnote_data_count(mn);
                    for (int i = 0; i < num; ++i) {
                        char vb[256];
                        exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
                    }
                }
                exif_data_unref(ld);
            }
            exif_loader_unref(loader);
        }
    }

    /* --- Route 3: exercise exif_array_set_byte_order (uncovered route-in to
       exif_get_sshort) directly over a mutable copy of the payload, so the
       conversion helper's own byte reads are driven by fuzz bytes. The count
       is carved from the input but bounded by what we actually allocated, so
       this helper call itself stays in-bounds (it is a coverage route, not an
       oracle). */
    if (payload_size >= 4) {
        unsigned int n = payload[0];               /* element count (<=255) */
        /* SHORT format => 2 bytes per element. Cap n to available bytes. */
        unsigned int avail = (unsigned int)(payload_size / 2);
        if (n > avail) n = avail;
        if (n > 0) {
            uint8_t *tmp = (uint8_t *)malloc((size_t)n * 2);
            if (tmp) {
                memcpy(tmp, payload, (size_t)n * 2);
                ExifByteOrder o1 = (payload[1] & 1) ? EXIF_BYTE_ORDER_MOTOROLA
                                                    : EXIF_BYTE_ORDER_INTEL;
                exif_array_set_byte_order(EXIF_FORMAT_SHORT, tmp, n,
                                          o1, other_order(o1));
                free(tmp);
            }
        }
    }

    free(buf);
    return 0;
}