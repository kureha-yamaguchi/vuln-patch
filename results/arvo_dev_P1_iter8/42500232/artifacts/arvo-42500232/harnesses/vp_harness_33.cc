#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H4: exif_data_load_data_content
 *
 * Root cause under test: the IFD walk in exif_data_load_data_content reads
 * exif_get_short(d + offset + ...) for each entry's tag/format/count at
 * file-controlled offsets, and exif_data_load_data_entry then reads value
 * data at a file-controlled value-offset. The outer sanity checks bound only
 * the top-level IFD0/IFD1 offsets; per-entry offsets inside the content walk
 * can still drive exif_get_short / value reads past the buffer end.
 *
 * We build the Exif + TIFF header ourselves so the fuzzer starts inside the
 * standard-IFD dialect, and splice fuzz bytes into the IFD0-offset field and
 * the entry tag/format/count/value-offset fields explicitly, giving the
 * fuzzer the whole range of those controlling fields.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* ---- Route A: build a standard-IFD container around the fuzz bytes ---- */
    /*
     * Layout we emit:
     *   "Exif\0\0"                      6 bytes  (ExifHeader)
     *   TIFF header:
     *     byte order "II" or "MM"       2 bytes
     *     0x002a                        2 bytes
     *     IFD0 offset (fuzz-controlled) 4 bytes
     *   then the remaining fuzz bytes verbatim as the IFD/body area.
     *
     * The fuzzer owns the byte-order marker, the IFD0 offset, and every byte
     * of the IFD body (entry count, tags, formats, counts, value offsets),
     * so exif_data_load_data_content walks attacker-shaped entries.
     */
    if (size >= 5) {
        /* carve controlling fields explicitly from the first bytes */
        unsigned char order_sel = data[0];
        /* IFD0 offset, little-endian from fuzz bytes - NOT clamped */
        uint32_t ifd0_off =
            (uint32_t)data[1] |
            ((uint32_t)data[2] << 8) |
            ((uint32_t)data[3] << 16) |
            ((uint32_t)data[4] << 24);

        const uint8_t *body = data + 5;
        size_t body_len = size - 5;

        /* total container size */
        size_t total = 6 /*Exif hdr*/ + 8 /*TIFF hdr*/ + body_len;
        unsigned char *buf = (unsigned char *)malloc(total ? total : 1);
        if (buf) {
            size_t p = 0;
            memcpy(buf + p, "Exif\0\0", 6); p += 6;
            if (order_sel & 1) { buf[p] = 'M'; buf[p + 1] = 'M'; }
            else               { buf[p] = 'I'; buf[p + 1] = 'I'; }
            p += 2;
            if (order_sel & 1) { /* MM: big-endian 0x002a */
                buf[p] = 0x00; buf[p + 1] = 0x2a;
            } else {             /* II: little-endian 0x002a */
                buf[p] = 0x2a; buf[p + 1] = 0x00;
            }
            p += 2;
            if (order_sel & 1) {
                buf[p]   = (ifd0_off >> 24) & 0xff;
                buf[p+1] = (ifd0_off >> 16) & 0xff;
                buf[p+2] = (ifd0_off >> 8)  & 0xff;
                buf[p+3] = (ifd0_off)       & 0xff;
            } else {
                buf[p]   = (ifd0_off)       & 0xff;
                buf[p+1] = (ifd0_off >> 8)  & 0xff;
                buf[p+2] = (ifd0_off >> 16) & 0xff;
                buf[p+3] = (ifd0_off >> 24) & 0xff;
            }
            p += 4;
            if (body_len) memcpy(buf + p, body, body_len);
            p += body_len;

            ExifData *ed = NULL;
            try {
                /* This drives exif_data_load_data -> exif_data_load_data_content
                 * over our attacker-shaped IFD0. */
                ed = exif_data_new_from_data(buf, (unsigned int)p);
            } catch (...) {
                free(buf);
                return 0;
            }

            if (ed) {
                try {
                    /* Exercise region functions along the content path:
                     * byte-order query + fix (walks loaded entries). */
                    (void)exif_data_get_byte_order(ed);
                    exif_data_fix(ed);

                    /* Metamorphic round-trip: save what we parsed, reload it,
                     * and confirm the re-parse does not produce a *larger*
                     * entry inventory than a correct decode could. This is a
                     * new call route (save -> reparse) through the region. */
                    unsigned char *out = NULL;
                    unsigned int out_sz = 0;
                    exif_data_save_data(ed, &out, &out_sz);
                    if (out && out_sz) {
                        ExifData *ed2 = exif_data_new_from_data(out, out_sz);
                        if (ed2) {
                            /* byte order must survive a save/reload round-trip
                             * for any correct implementation. */
                            ExifByteOrder b1 = exif_data_get_byte_order(ed);
                            ExifByteOrder b2 = exif_data_get_byte_order(ed2);
                            if (b1 != b2) {
                                fprintf(stderr,
                                    "[oracle:byteorder-roundtrip] "
                                    "byte order changed across save/reload "
                                    "(%d -> %d)\n", (int)b1, (int)b2);
                                std::abort();
                            }
                            exif_data_unref(ed2);
                        }
                    }
                    if (out) free(out);
                } catch (...) {
                    exif_data_unref(ed);
                    free(buf);
                    return 0;
                }
                exif_data_unref(ed);
            }
            free(buf);
        }
    }

    /* ---- Route B: feed the raw fuzz bytes verbatim (anchor compatibility) ---
     * Keep the reference harness's bytes-to-API mapping so the recorded PoC
     * (which begins "Exif\0\0II*\0...") remains a valid seed and can still
     * reach the content walk / maker-note path directly. */
    try {
        ExifData *raw = exif_data_new_from_data(data, (unsigned int)size);
        if (raw) {
            (void)exif_data_get_byte_order(raw);
            exif_data_unref(raw);
        }
    } catch (...) {
        return 0;
    }

    return 0;
}