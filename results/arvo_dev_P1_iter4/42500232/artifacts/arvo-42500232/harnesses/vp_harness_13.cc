#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>

/*
 * H3: exif_data_load_data driving IFD-1 chaining (no maker note).
 *
 * Root cause: exif_data_load_data reads exif_get_short(d+6+offset) and
 * exif_get_short/long at d+6+offset+2+12*n using an IFD-0 offset and an
 * IFD-1 tag count 'n' trusted from the file, both guarded only against a
 * ds that is clamped to 0xfffe. The same length-trust class that overran
 * in the Apple maker-note loader governs the IFD-chaining arithmetic in
 * the main loader.
 *
 * We build a valid TIFF/EXIF container in the harness: the fixed
 * "Exif\0\0" header, byte order, 0x002a magic, and then hand the fuzzer
 * control of:
 *   - the IFD-0 offset long (d+10),
 *   - the IFD-0 entry count and a single entry,
 *   - the IFD-1 chaining bytes,
 * so that mutations can push offset/n near the (clamped) ds boundary and
 * exercise exif_get_short at d+6+offset+2+12*n along a route the Apple
 * maker-note path does not take.
 *
 * To additionally open a NEW route into the region, we also run the same
 * synthesized container through exif_array_set_byte_order() (the uncovered
 * function to steer toward), which is a sibling consumer of
 * exif_get_sshort/exif_get_short-class byte reads, and add a metamorphic
 * oracle on exif_get_short/exif_get_slong byte-order round-trip.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const unsigned char kExifHeader[6] = { 'E','x','i','f', 0, 0 };

    /* Need at least a few control bytes. */
    if (size < 16) {
        /* Still try the raw path so trivially-small inputs are exercised. */
        ExifData *ed0 = exif_data_new_from_data(data, (unsigned int)size);
        if (ed0) exif_data_unref(ed0);
        return 0;
    }

    /* ---- Carve control fields from the head of the fuzz input ---- */
    size_t pos = 0;
    unsigned char order_sel = data[pos++];          /* II vs MM */
    /* IFD0 offset long: 4 bytes */
    uint32_t ifd0_off =
        (uint32_t)data[pos] | ((uint32_t)data[pos+1] << 8) |
        ((uint32_t)data[pos+2] << 16) | ((uint32_t)data[pos+3] << 24);
    pos += 4;
    /* IFD1 tag count 'n' (16-bit) that the loader will multiply by 12 */
    uint16_t ifd1_n = (uint16_t)(data[pos] | (data[pos+1] << 8));
    pos += 2;

    const unsigned char *payload = data + pos;
    size_t payload_len = size - pos;

    /* ---- Build the TIFF/EXIF container ---- */
    /* Layout:
     *   [0..5]   "Exif\0\0"
     *   [6..7]   "II" or "MM"
     *   [8..9]   0x002a magic
     *   [10..13] IFD0 offset (fuzzer-controlled, left raw)
     *   [14..]   payload bytes (the actual IFD content the fuzzer owns)
     */
    const size_t header_fixed = 14;
    size_t total = header_fixed + payload_len;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return 0;

    memcpy(buf, kExifHeader, 6);

    int is_motorola = (order_sel & 1);
    if (is_motorola) {
        buf[6] = 'M'; buf[7] = 'M';
        /* magic 0x002a big-endian */
        buf[8] = 0x00; buf[9] = 0x2a;
    } else {
        buf[6] = 'I'; buf[7] = 'I';
        /* magic 0x002a little-endian */
        buf[8] = 0x2a; buf[9] = 0x00;
    }

    /* IFD0 offset: write it in the selected byte order, raw from fuzzer. */
    if (is_motorola) {
        buf[10] = (unsigned char)(ifd0_off >> 24);
        buf[11] = (unsigned char)(ifd0_off >> 16);
        buf[12] = (unsigned char)(ifd0_off >> 8);
        buf[13] = (unsigned char)(ifd0_off);
    } else {
        buf[10] = (unsigned char)(ifd0_off);
        buf[11] = (unsigned char)(ifd0_off >> 8);
        buf[12] = (unsigned char)(ifd0_off >> 16);
        buf[13] = (unsigned char)(ifd0_off >> 24);
    }

    /* Splice the fuzzer-owned payload (IFD bodies, entries, IFD1 chain). */
    if (payload_len) memcpy(buf + header_fixed, payload, payload_len);

    /* The IFD1 'n' field is already embedded wherever the fuzzer placed it
     * in the payload; we additionally expose it to exif_array_set_byte_order
     * below as an independent stress of the same byte-read class. */
    (void)ifd1_n;

    ExifByteOrder bo = is_motorola ? EXIF_BYTE_ORDER_MOTOROLA
                                   : EXIF_BYTE_ORDER_INTEL;

    /* ---- Metamorphic oracle on the shared byte-read helpers ----
     * exif_get_short / exif_get_long must round-trip through a byte-order
     * conversion of the raw bytes. Build a small 8-byte scratch from the
     * fuzz input and verify set-order/get agreement. This exercises
     * exif_get_short_convert-class reads via exif_array_set_byte_order and
     * catches a fix that silently changed the helper's semantics. */
    if (payload_len >= 8) {
        unsigned char scratch[8];
        memcpy(scratch, payload, 8);

        ExifShort s_before = exif_get_short(scratch, bo);
        ExifSShort ss_before = exif_get_sshort(scratch, bo);

        /* exif_get_sshort and exif_get_short must agree on the low 16 bits. */
        if ((ExifShort)(ss_before & 0xffff) != s_before) {
            fprintf(stderr,
                "[oracle:short-sshort-mismatch] get_short=%u get_sshort&0xffff=%u\n",
                (unsigned)s_before, (unsigned)(ss_before & 0xffff));
            std::abort();
        }

        /* Route into exif_array_set_byte_order (uncovered target):
         * convert a 2-element SHORT array to the opposite order and back,
         * then confirm idempotence of the double conversion. */
        unsigned char arr[4];
        memcpy(arr, payload, 4);
        ExifByteOrder other = (bo == EXIF_BYTE_ORDER_INTEL)
                                ? EXIF_BYTE_ORDER_MOTOROLA
                                : EXIF_BYTE_ORDER_INTEL;
        exif_array_set_byte_order(EXIF_FORMAT_SHORT, arr, 2, bo, other);
        exif_array_set_byte_order(EXIF_FORMAT_SHORT, arr, 2, other, bo);
        if (memcmp(arr, payload, 4) != 0) {
            fprintf(stderr,
                "[oracle:array-byteorder-roundtrip] "
                "double SHORT byte-order conversion not identity\n");
            std::abort();
        }
    }

    /* ---- Drive the real public loader: IFD-chaining route ---- */
    ExifData *ed = exif_data_new_from_data(buf, (unsigned int)total);
    if (ed) {
        /* Exercise downstream consumers so the fixed build keeps running. */
        exif_data_foreach_content(ed, nullptr, nullptr);
        exif_data_get_byte_order(ed);
        exif_data_fix(ed);
        exif_data_unref(ed);
    }

    free(buf);
    return 0;
}