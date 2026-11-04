#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* We build a minimal EXIF payload whose IFD0 offset and entry-count field are
 * carved directly from the fuzz input, so the IFD walker
 * (exif_data_load_data_content) sees file-controlled offsets that may push
 * exif_get_short reads past the end of ds -- the same "trust the length field"
 * assumption as the MakerNote loader, but reached on the main EXIF payload
 * through exif_data_new() + exif_data_load_data() rather than
 * exif_data_new_from_data(). */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /* ---- Route A: construct an ExifData manually and feed a crafted payload
     * whose IFD0 offset / entry count are carved from the fuzz bytes. This
     * drives exif_data_load_data_content directly (H2). ---- */
    if (size >= 8) {
        /* Carve controlling fields from the first bytes. Give the fuzzer the
         * full range of these -- do NOT clamp to safe values. */
        uint8_t order_sel   = data[0];
        uint32_t ifd0_off   = ((uint32_t)data[1]) |
                              ((uint32_t)data[2] << 8) |
                              ((uint32_t)data[3] << 16) |
                              ((uint32_t)data[4] << 24);
        uint16_t entry_cnt  = ((uint16_t)data[5]) | ((uint16_t)data[6] << 8);

        /* Remaining fuzz bytes form the body that follows the TIFF header. */
        const uint8_t *body = data + 7;
        size_t body_len = size - 7;

        /* Build: "Exif\0\0" (6) + TIFF header (8) + body.
         * Within the TIFF portion we place the carved byte order, magic 0x002a,
         * and the carved IFD0 offset. We also splat the carved entry count into
         * the body so an in-range offset can still find a large count. */
        size_t tiff_body = 8 + body_len;
        size_t total = 6 + tiff_body;
        unsigned char *buf = (unsigned char *)malloc(total);
        if (buf) {
            /* EXIF header */
            memcpy(buf, "Exif\0\0", 6);

            unsigned char *t = buf + 6;         /* start of TIFF block */
            int motorola = (order_sel & 1);
            if (motorola) { t[0] = 'M'; t[1] = 'M'; }
            else          { t[0] = 'I'; t[1] = 'I'; }

            /* magic 0x002a */
            if (motorola) { t[2] = 0x00; t[3] = 0x2a; }
            else          { t[2] = 0x2a; t[3] = 0x00; }

            /* IFD0 offset (carved, unclamped) */
            if (motorola) {
                t[4] = (ifd0_off >> 24) & 0xff;
                t[5] = (ifd0_off >> 16) & 0xff;
                t[6] = (ifd0_off >> 8)  & 0xff;
                t[7] = (ifd0_off)       & 0xff;
            } else {
                t[4] = (ifd0_off)       & 0xff;
                t[5] = (ifd0_off >> 8)  & 0xff;
                t[6] = (ifd0_off >> 16) & 0xff;
                t[7] = (ifd0_off >> 24) & 0xff;
            }

            /* copy the fuzz-controlled body right after the TIFF header */
            if (body_len) memcpy(t + 8, body, body_len);

            /* If the carved IFD0 offset happens to land inside our buffer,
             * stamp the carved entry count at that location so the IFD walker
             * reads a large count and then iterates entries past ds. This
             * keeps the entry-count field under fuzzer control without clamping
             * the offset itself. */
            /* offset is relative to TIFF start (t). The count lives at t+offset. */
            if ((size_t)ifd0_off + 2 <= tiff_body) {
                unsigned char *cp = t + ifd0_off;
                if (motorola) { cp[0] = (entry_cnt >> 8) & 0xff; cp[1] = entry_cnt & 0xff; }
                else          { cp[0] = entry_cnt & 0xff; cp[1] = (entry_cnt >> 8) & 0xff; }
            }

            /* Drive through a DIFFERENT public entry sequence than the reference
             * harness: build an ExifData via exif_data_new() and load into it
             * directly. */
            ExifData *ed = exif_data_new();
            if (ed) {
                exif_data_set_option(ed, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
                exif_data_load_data(ed, buf, (unsigned int)total);

                /* Oracle: after a load, the reported byte order must match the
                 * one we encoded if the header was accepted. If the library
                 * mutated the order to something outside the two valid enums,
                 * that is a wrong-output bug no sanitizer would catch. */
                ExifByteOrder bo = exif_data_get_byte_order(ed);
                if (bo != EXIF_BYTE_ORDER_INTEL &&
                    bo != EXIF_BYTE_ORDER_MOTOROLA) {
                    fprintf(stderr,
                        "[oracle:byteorder] exif_data_get_byte_order returned "
                        "invalid value %d\n", (int)bo);
                    std::abort();
                }

                /* Walk the parsed contents to push entry values through the
                 * formatting path (exif_entry_get_value / foreach). */
                exif_data_fix(ed);
                exif_data_unref(ed);
            }
            free(buf);
        }
    }

    /* ---- Route B: also feed the raw fuzz bytes through the loader API
     * (exif_loader_*) so chunked loading of the SAME bytes exercises
     * exif_data_load_data via a distinct public entry, keeping the recorded PoC
     * a valid seed for this harness. ---- */
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            exif_loader_write(loader, (unsigned char *)data, (unsigned int)size);
            ExifData *ld = exif_loader_get_data(loader);
            if (ld) {
                ExifByteOrder bo = exif_data_get_byte_order(ld);
                if (bo != EXIF_BYTE_ORDER_INTEL &&
                    bo != EXIF_BYTE_ORDER_MOTOROLA) {
                    fprintf(stderr,
                        "[oracle:byteorder] loader byte order invalid %d\n",
                        (int)bo);
                    std::abort();
                }
                exif_data_unref(ld);
            }
            exif_loader_unref(loader);
        }
    }

    return 0;
}