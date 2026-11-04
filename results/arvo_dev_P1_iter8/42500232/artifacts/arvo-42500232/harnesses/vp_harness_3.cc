#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H3: exif_data_load_data via the streaming loader entry point.
 *
 * Root cause under test: exif_data_load_data trusts file-controlled
 * IFD offset / entry-count fields when it computes
 *   n      = exif_get_short(d + 6 + offset)
 *   offset = exif_get_long (d + 6 + offset + 2 + 12*n)
 * with only coarse bound checks keyed off the (capped) ds. The same
 * trust-the-file-offset assumption that overflows in the Apple maker-note
 * loader is made here, reaching exif_get_short / exif_get_sshort directly
 * through the standard IFD walk rather than the maker-note path.
 *
 * NEW ROUTE: we reach exif_data_load_data through exif_loader_get_data
 * (fed by exif_loader_write_data) instead of exif_data_new_from_data,
 * so the attacker bytes flow in through the streaming loader state
 * machine — a public entry point no accepted harness exercises.
 *
 * We build the EXIF+TIFF container ourselves and splice the fuzz bytes
 * into the fields that matter (byte order, IFD0 offset, entry count,
 * entry bodies, IFD1 offset long), giving the fuzzer the full range of
 * those controlling fields rather than clamping them to safe values.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need a few control bytes plus some payload. */
    if (size < 8) return 0;

    /* Carve control fields explicitly from the head of the input. */
    const unsigned char order_sel = data[0];            /* II vs MM        */
    const uint32_t ifd0_off = ((uint32_t)data[1]) |     /* IFD0 offset     */
                              ((uint32_t)data[2] << 8) |
                              ((uint32_t)data[3] << 16) |
                              ((uint32_t)data[4] << 24);
    const uint16_t entry_n = (uint16_t)(((uint32_t)data[5]) |
                                        ((uint32_t)data[6] << 8)); /* IFD entry count */

    /* The rest of the fuzz bytes form the TIFF body payload, which the
     * library walks using the above (unchecked) offsets/counts. */
    const uint8_t *payload = data + 7;
    size_t payload_len = size - 7;

    /* Build: "Exif\0\0" + TIFF header (8 bytes) + payload.
     *   bytes 0..1 : byte order marker "II" or "MM"
     *   bytes 2..3 : 0x002a fixed marker (correct endianness)
     *   bytes 4..7 : IFD0 offset (fuzzer-controlled)
     * The ds seen by exif_data_load_data is "6 + tiff section size".
     */
    const int intel = (order_sel & 1) != 0;

    size_t tiff_len = 8 + payload_len;
    size_t total = 6 + tiff_len;

    /* Cap the container to keep per-input work small and fast. */
    if (total > 70000) return 0;

    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return 0;

    /* EXIF header. */
    memcpy(buf, "Exif\0\0", 6);

    unsigned char *tiff = buf + 6;

    if (intel) {
        tiff[0] = 'I'; tiff[1] = 'I';
        tiff[2] = 0x2a; tiff[3] = 0x00;
        tiff[4] = (unsigned char)(ifd0_off & 0xff);
        tiff[5] = (unsigned char)((ifd0_off >> 8) & 0xff);
        tiff[6] = (unsigned char)((ifd0_off >> 16) & 0xff);
        tiff[7] = (unsigned char)((ifd0_off >> 24) & 0xff);
    } else {
        tiff[0] = 'M'; tiff[1] = 'M';
        tiff[2] = 0x00; tiff[3] = 0x2a;
        tiff[4] = (unsigned char)((ifd0_off >> 24) & 0xff);
        tiff[5] = (unsigned char)((ifd0_off >> 16) & 0xff);
        tiff[6] = (unsigned char)((ifd0_off >> 8) & 0xff);
        tiff[7] = (unsigned char)(ifd0_off & 0xff);
    }

    /* Copy the fuzz payload into the TIFF body. If there is room where the
     * IFD0 offset points, plant the entry-count short there so the fuzzer
     * can drive the IFD walk; otherwise the raw payload still lets the
     * offset land out of range near the ds boundary. */
    if (payload_len) memcpy(tiff + 8, payload, payload_len);

    /* If the carved IFD0 offset points inside our TIFF body (with room for a
     * 2-byte count), overwrite those two bytes with the fuzzer's entry_n so
     * exif_get_short(d + 6 + offset) reads an attacker-chosen count that
     * drives the subsequent offset + 6 + 2 + 12*n + 4 computation. */
    if (ifd0_off + 2 <= tiff_len) {
        unsigned char *p = tiff + ifd0_off;
        if (intel) {
            p[0] = (unsigned char)(entry_n & 0xff);
            p[1] = (unsigned char)((entry_n >> 8) & 0xff);
        } else {
            p[0] = (unsigned char)((entry_n >> 8) & 0xff);
            p[1] = (unsigned char)(entry_n & 0xff);
        }
    }

    /* ---- NEW ROUTE: stream the container through the loader API ---- */
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        /* Feed in two chunks to exercise the loader state machine, then
         * pull the parsed ExifData which internally calls
         * exif_data_load_data on the accumulated bytes. */
        size_t half = total / 2;
        if (half == 0) half = total;
        exif_loader_write_data(loader, buf, (unsigned int)half);
        if (half < total)
            exif_loader_write_data(loader, buf + half,
                                   (unsigned int)(total - half));

        ExifData *ld = exif_loader_get_data(loader);
        if (ld) {
            /* Drive the parsed state a little further, then release. */
            exif_data_fix(ld);
            exif_data_unref(ld);
        }
        exif_loader_unref(loader);
    }

    /* Also drive the same bytes directly through the in-memory entry point
     * so the capped-ds IFD walk is exercised a second way. */
    ExifData *ed = exif_data_new_from_data(buf, (unsigned int)total);
    if (ed) {
        exif_data_unref(ed);
    }

    free(buf);
    return 0;
}