#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Byte orders to iterate for the exif_array_set_byte_order route. */
static const ExifByteOrder kOrders[2] = {
    EXIF_BYTE_ORDER_INTEL,
    EXIF_BYTE_ORDER_MOTOROLA,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    /*
     * Route 1 (ANCHOR): feed the raw fuzz bytes directly to the public
     * entry point exactly as the reference harness does, so the recorded
     * PoC (raw 'Exif' header) still reaches exif_data_load_data ->
     * interpret_maker_note -> exif_mnote_data_apple_load -> exif_get_sshort.
     */
    {
        ExifData *raw = exif_data_new_from_data(data, size);
        if (raw) {
            /*
             * NEW ROUTE into the region: exif_data_set_byte_order walks
             * every loaded entry and calls exif_array_set_byte_order,
             * which in turn calls exif_get_sshort/exif_get_short_convert
             * on the entry data buffers sized during the trusted-offset
             * load.  This drives the same helper family through a public
             * entry point no accepted harness exercises for conversion.
             */
            ExifByteOrder orig = exif_data_get_byte_order(raw);
            ExifByteOrder other =
                (orig == EXIF_BYTE_ORDER_INTEL) ? EXIF_BYTE_ORDER_MOTOROLA
                                                : EXIF_BYTE_ORDER_INTEL;
            exif_data_set_byte_order(raw, other);
            exif_data_set_byte_order(raw, orig);

            /*
             * Metamorphic oracle: setting the byte order to its current
             * value twice must be idempotent for the reported order.
             * Any correct implementation keeps get_byte_order() stable.
             */
            exif_data_set_byte_order(raw, orig);
            if (exif_data_get_byte_order(raw) != orig) {
                fprintf(stderr,
                        "[oracle:byteorder] set_byte_order not idempotent\n");
                std::abort();
            }

            exif_data_unref(raw);
        }
    }

    /*
     * Route 2 (NEW CONTAINER, H4): build a JPEG-marker-wrapped container
     * (SOI + APP1 + length + 'Exif\0\0' + fuzzed TIFF body) so that the
     * marker-scan branch of exif_data_load_data runs instead of the raw
     * 'Exif' header branch.  The APP1 length and the inner TIFF/MakerNote
     * bytes are owned by the fuzzer.
     *
     * Layout emitted:
     *   FF D8                         (SOI)
     *   FF E1                         (APP1 marker)
     *   LL LL                         (APP1 length, from fuzz byte[0..1])
     *   45 78 69 66 00 00             ("Exif\0\0")
     *   <remaining fuzz bytes as TIFF/IFD/MakerNote body>
     */
    {
        /* First two fuzz bytes drive the attacker-controlled APP1 length;
         * give libFuzzer the full 16-bit range (do not clamp to "safe"). */
        unsigned int app1_len = 0;
        const uint8_t *body = data;
        size_t body_size = size;
        if (size >= 2) {
            app1_len = ((unsigned int)data[0] << 8) | (unsigned int)data[1];
            body = data + 2;
            body_size = size - 2;
        }

        static const unsigned char exifsig[6] =
            {0x45, 0x78, 0x69, 0x66, 0x00, 0x00};

        /* total = SOI(2) + APP1 marker(2) + len(2) + "Exif\0\0"(6) + body */
        size_t total = 2 + 2 + 2 + sizeof(exifsig) + body_size;
        unsigned char *wrapped = (unsigned char *)malloc(total ? total : 1);
        if (wrapped) {
            size_t p = 0;
            wrapped[p++] = 0xFF;  /* SOI */
            wrapped[p++] = 0xD8;
            wrapped[p++] = 0xFF;  /* APP1 */
            wrapped[p++] = 0xE1;
            wrapped[p++] = (unsigned char)((app1_len >> 8) & 0xFF);
            wrapped[p++] = (unsigned char)(app1_len & 0xFF);
            memcpy(wrapped + p, exifsig, sizeof(exifsig));
            p += sizeof(exifsig);
            if (body_size)
                memcpy(wrapped + p, body, body_size);
            p += body_size;

            ExifData *jp = exif_data_new_from_data(wrapped, (unsigned int)p);
            if (jp) {
                /* Drive the loaded state through the byte-order conversion
                 * route again (exif_array_set_byte_order -> exif_get_sshort)
                 * for this alternate ingress path. */
                for (int k = 0; k < 2; ++k)
                    exif_data_set_byte_order(jp, kOrders[k]);

                /* Exercise mnote extraction so sibling maker-note loaders
                 * reachable through the JPEG branch run. */
                ExifMnoteData *mn = exif_data_get_mnote_data(jp);
                if (mn) {
                    int num = exif_mnote_data_count(mn);
                    for (int i = 0; i < num; ++i) {
                        char vb[256];
                        exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
                    }
                }

                exif_data_unref(jp);
            }
            free(wrapped);
        }
    }

    return 0;
}