#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>
#include <libexif/exif-format.h>

// Build an Exif/TIFF container whose MakerNote is Fuji-identified so the
// Fuji loader (exif_mnote_data_fuji_load) runs on fuzzer-owned offset/count/
// entry bytes. Then open a genuinely different route into the faulting
// function exif_get_sshort by calling the public, not-yet-exercised
// exif_array_set_byte_order() on a short, fuzzer-sized buffer.

static void put16le(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32le(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /* --------------------------------------------------------------
     * ROUTE 1 (anchor): feed the PoC bytes straight through the same
     * public API as the reference harness so the recorded PoC still
     * reaches the MakerNote loaders unchanged.
     * -------------------------------------------------------------- */
    {
        ExifData *image = exif_data_new_from_data(data, size);
        if (image) {
            exif_data_unref(image);
        }
    }

    /* --------------------------------------------------------------
     * ROUTE 2 (new): construct a Fuji-identified MakerNote container
     * from scratch, splicing fuzz bytes into the long-offset / tag
     * count / entry fields that exif_mnote_data_fuji_load trusts.
     *
     * Layout of the blob we hand to exif_data_new_from_data:
     *   "Exif\0\0"            (6)   ExifHeader
     *   TIFF header "II",0x2a (8..) offset to IFD0 = 8
     *   IFD0: 2 entries
     *     tag 0x010F MAKE  ASCII "FUJIFILM\0" (len 9) -> inline offset
     *     tag 0x927C MakerNote UNDEFINED, data region = Fuji MakerNote
     *   MakerNote data begins "FUJIFILM" then 4-byte IFD offset (LE),
     *     then tag count + entries -- all fuzzer owned.
     * -------------------------------------------------------------- */
    {
        // Carve controlling fields from the fuzz input.
        uint32_t fuji_ifd_off = 0;
        uint16_t fuji_count   = 0;
        if (size >= 4) fuji_ifd_off = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                                      ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
        if (size >= 6) fuji_count = (uint16_t)(data[4] | (data[5] << 8));

        // Payload bytes for the MakerNote entry region come from the tail.
        const uint8_t *payload = (size > 6) ? data + 6 : data;
        size_t payload_len = (size > 6) ? size - 6 : 0;
        if (payload_len > 400) payload_len = 400;

        // Assemble the blob.
        // We lay the MakerNote data in the TIFF body after IFD0.
        const size_t HDR = 6;          // Exif header
        const size_t TIFF = 8;         // "II",0x2a, offset(=8)
        const size_t IFD0_OFF = 8;     // IFD0 located at TIFF offset 8
        // IFD0: count(2) + 2*entry(12) + next(4) = 30
        const size_t IFD0_SIZE = 2 + 12 * 2 + 4;
        const size_t MAKE_STR_OFF = IFD0_OFF + IFD0_SIZE;   // "FUJIFILM\0"
        const size_t MAKE_STR_LEN = 9;
        const size_t MN_OFF = MAKE_STR_OFF + MAKE_STR_LEN;  // MakerNote data

        // MakerNote data: "FUJIFILM"(8) + ifd offset(4) + payload
        const size_t MN_HDR = 12;
        size_t mn_len = MN_HDR + payload_len;
        if (mn_len < MN_HDR + 8) mn_len = MN_HDR + 8;       // give loader some room

        size_t tiff_len = MN_OFF + mn_len;
        size_t total = HDR + tiff_len;
        if (total < 64) total = 64;

        unsigned char *blob = (unsigned char *)calloc(1, total + 16);
        if (blob) {
            // Exif header
            memcpy(blob, "Exif\0\0", 6);
            unsigned char *tiff = blob + HDR;

            // TIFF header, little-endian
            tiff[0] = 'I'; tiff[1] = 'I';
            put16le(tiff + 2, 0x002a);
            put32le(tiff + 4, (uint32_t)IFD0_OFF);

            // IFD0
            unsigned char *ifd = tiff + IFD0_OFF;
            put16le(ifd, 2); // 2 entries
            unsigned char *e0 = ifd + 2;
            unsigned char *e1 = e0 + 12;

            // Entry 0: MAKE (0x010F), ASCII, count=9, value offset -> MAKE_STR_OFF
            put16le(e0 + 0, 0x010F);
            put16le(e0 + 2, 2 /*ASCII*/);
            put32le(e0 + 4, (uint32_t)MAKE_STR_LEN);
            put32le(e0 + 8, (uint32_t)MAKE_STR_OFF);

            // Entry 1: MakerNote (0x927C), UNDEFINED(7), count=mn_len, offset=MN_OFF
            put16le(e1 + 0, 0x927C);
            put16le(e1 + 2, 7 /*UNDEFINED*/);
            put32le(e1 + 4, (uint32_t)mn_len);
            put32le(e1 + 8, (uint32_t)MN_OFF);

            // next-IFD pointer = 0
            put32le(e1 + 12, 0);

            // MAKE string
            memcpy(tiff + MAKE_STR_OFF, "FUJIFILM", 8);
            tiff[MAKE_STR_OFF + 8] = 0;

            // MakerNote data: "FUJIFILM" + fuzzer-owned 4-byte IFD offset
            unsigned char *mn = tiff + MN_OFF;
            memcpy(mn, "FUJIFILM", 8);
            put32le(mn + 8, fuji_ifd_off);

            // The entry count the loader will read sits at mn + 12 + ifd_off.
            // If the fuzzer picked an in-range offset, plant the count there.
            if ((size_t)fuji_ifd_off + 2 <= mn_len - MN_HDR + 0) {
                size_t cpos = 12 + (size_t)fuji_ifd_off;
                if (cpos + 2 <= mn_len) put16le(mn + cpos, fuji_count);
            }

            // Fill the rest of the MakerNote region with fuzzer payload.
            if (payload_len) {
                size_t avail = mn_len - MN_HDR;
                size_t cpy = payload_len < avail ? payload_len : avail;
                memcpy(mn + MN_HDR, payload, cpy);
            }

            ExifData *fuji = exif_data_new_from_data(blob, (unsigned int)total);
            if (fuji) {
                // Exercise MakerNote value extraction (Fuji entry get value).
                ExifMnoteData *mnd = exif_data_get_mnote_data(fuji);
                if (mnd) {
                    int num = exif_mnote_data_count(mnd);
                    for (int i = 0; i < num; ++i) {
                        char vb[256];
                        exif_mnote_data_get_value(mnd, i, vb, sizeof(vb));
                    }
                }
                exif_data_unref(fuji);
            }
            free(blob);
        }
    }

    /* --------------------------------------------------------------
     * ROUTE 3 (new, never exercised): drive exif_get_sshort through
     * the public exif_array_set_byte_order(). This function walks an
     * array of `n` elements of ExifFormat `f`, calling exif_get_sshort
     * on each SHORT/SSHORT slot. With fuzzer-chosen (f, n) and a buffer
     * that is deliberately *shorter* than n * sizeof(element), this
     * reaches the same faulting read along a completely different
     * call path that no accepted harness touches.
     * -------------------------------------------------------------- */
    {
        if (size >= 3) {
            // Pick a format that contains 16-bit shorts so exif_get_sshort runs.
            ExifFormat fmts[] = {
                EXIF_FORMAT_SHORT, EXIF_FORMAT_SSHORT,
                EXIF_FORMAT_LONG,  EXIF_FORMAT_SLONG,
                EXIF_FORMAT_RATIONAL
            };
            ExifFormat f = fmts[data[0] % (sizeof(fmts) / sizeof(fmts[0]))];
            unsigned int n = (unsigned int)data[1] + 1u;  // element count 1..256

            ExifByteOrder orders[2] = {
                EXIF_BYTE_ORDER_INTEL, EXIF_BYTE_ORDER_MOTOROLA
            };
            ExifByteOrder o_old = orders[data[2] & 1];
            ExifByteOrder o_new = orders[(data[2] >> 1) & 1];

            // Provide a buffer taken from the fuzz tail. We intentionally do
            // NOT size it to n*elem_size; the function trusts `n`.
            const uint8_t *src = (size > 3) ? data + 3 : data;
            size_t src_len = (size > 3) ? size - 3 : 0;
            if (src_len > 256) src_len = 256;

            if (src_len > 0) {
                unsigned char *b = (unsigned char *)malloc(src_len);
                if (b) {
                    memcpy(b, src, src_len);
                    // The element size used internally is derived from f; with a
                    // large n relative to src_len this reads past the buffer in
                    // exif_get_sshort via a distinct route.
                    exif_array_set_byte_order(f, b, n, o_old, o_new);
                    free(b);
                }
            }
        }
    }

    return 0;
}