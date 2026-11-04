#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H3: exif_data_load_data's IFD1-offset reads.
 *
 * After parsing IFD0, exif_data_load_data does:
 *     n = exif_get_short(d + 6 + offset, order);
 *     if (offset + 6 + 2 + 12*n + 4 > ds) return;
 *     offset = exif_get_long(d + 6 + offset + 2 + 12*n, order);
 *
 * Here `offset` is the IFD0 offset field (bytes 10..13 of the TIFF header)
 * and `n` is the 2-byte IFD0 entry count at d+6+offset. Both come straight
 * from the file and are only guarded by that single arithmetic bound, which
 * trusts the length fields. This harness carves `offset` and `n` directly
 * from the fuzz bytes (UNCLAMPED) and lays them into a TIFF structure, so
 * the IFD1 reads land near/over the ds boundary.
 *
 * Route novelty: we reconstruct the EXIF payload ourselves and feed it
 * through the chunk-fed public entry exif_loader_write()/exif_loader_get_data()
 * (an alternate path into exif_data_load_data) *before* the direct
 * exif_data_new_from_data() anchor call.
 */

static const unsigned char kExifHdr[6] = { 'E','x','i','f', 0, 0 };

static void exercise(ExifData *image) {
    if (!image) return;
    exif_data_get_mnote_data(image);
    unsigned char *obuf = NULL;
    unsigned int osz = 0;
    exif_data_save_data(image, &obuf, &osz);
    free(obuf);
    exif_data_fix(image);
    exif_data_unref(image);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* --- Anchor: feed raw fuzz bytes to the public API exactly like the
     * reference harness, preserving the recorded PoC's bytes-to-API mapping. */
    {
        ExifData *image = exif_data_new_from_data(data, size);
        exercise(image);
    }

    /* --- New route: drive the same bytes through the chunk-fed loader. */
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            /* Split into two writes so the incremental path is actually used. */
            if (size > 4) {
                size_t half = size / 2;
                exif_loader_write(loader, const_cast<unsigned char *>(data), half);
                exif_loader_write(loader, const_cast<unsigned char *>(data + half),
                                  size - half);
            } else {
                exif_loader_write(loader, const_cast<unsigned char *>(data),
                                  (unsigned int)size);
            }
            ExifData *ld = exif_loader_get_data(loader);
            exercise(ld);
            exif_loader_unref(loader);
        }
    }

    /* --- H3 focus: synthesize a TIFF whose IFD0 offset and IFD0 entry-count
     * (n) are carved from the fuzz bytes so the IFD1-offset arithmetic in
     * exif_data_load_data is forced near/over the ds boundary. */
    if (size >= 8) {
        /* Carve controlling fields directly from fuzz bytes, UNCLAMPED. */
        uint8_t  byte_order_sel = data[0];          /* II vs MM */
        uint32_t ifd0_offset = (uint32_t)data[1]
                             | ((uint32_t)data[2] << 8)
                             | ((uint32_t)data[3] << 16)
                             | ((uint32_t)data[4] << 24);
        uint16_t n = (uint16_t)(data[5] | ((uint16_t)data[6] << 8));

        /* Remaining bytes become filler payload after the TIFF header, so the
         * total allocated buffer size (ds) stays attacker-reachable but the
         * carved offset/n can point beyond it. */
        const uint8_t *payload = data + 7;
        size_t payload_len = size - 7;

        /* We want a buffer that holds: EXIF header (6) + TIFF header (8) +
         * some payload, with ds modest so that a large ifd0_offset or n blows
         * past the bound without us over-allocating. Cap payload so we keep
         * the boundary tight and reachable. */
        if (payload_len > 4096) payload_len = 4096;

        size_t tiff_len = 8 + payload_len;          /* TIFF: hdr(8) + data   */
        size_t total = 6 + tiff_len;                /* Exif header + TIFF    */

        unsigned char *buf = (unsigned char *)malloc(total);
        if (buf) {
            size_t p = 0;
            memcpy(buf + p, kExifHdr, 6); p += 6;   /* "Exif\0\0"            */

            /* TIFF byte order mark. */
            int intel = (byte_order_sel & 1) == 0;
            if (intel) { buf[p] = 'I'; buf[p + 1] = 'I'; }
            else       { buf[p] = 'M'; buf[p + 1] = 'M'; }
            p += 2;

            /* Magic 0x002A. */
            if (intel) { buf[p] = 0x2a; buf[p + 1] = 0x00; }
            else       { buf[p] = 0x00; buf[p + 1] = 0x2a; }
            p += 2;

            /* IFD0 offset (the carved, unclamped value). */
            if (intel) {
                buf[p]     = (unsigned char)(ifd0_offset & 0xff);
                buf[p + 1] = (unsigned char)((ifd0_offset >> 8) & 0xff);
                buf[p + 2] = (unsigned char)((ifd0_offset >> 16) & 0xff);
                buf[p + 3] = (unsigned char)((ifd0_offset >> 24) & 0xff);
            } else {
                buf[p]     = (unsigned char)((ifd0_offset >> 24) & 0xff);
                buf[p + 1] = (unsigned char)((ifd0_offset >> 16) & 0xff);
                buf[p + 2] = (unsigned char)((ifd0_offset >> 8) & 0xff);
                buf[p + 3] = (unsigned char)(ifd0_offset & 0xff);
            }
            p += 4;

            /* Fill the rest with the fuzz payload. If the carved ifd0_offset
             * happens to fall inside this region, the IFD0 entry count read
             * there will see attacker bytes; otherwise the carved n below is
             * placed at a plausible spot for mutation to line up. */
            if (payload_len) memcpy(buf + p, payload, payload_len);

            /* If ifd0_offset points within the TIFF payload region, plant the
             * carved entry-count n at d+6+offset (== buf+6+offset here, i.e.
             * within our TIFF after the 6-byte Exif header mapping that
             * load_data applies internally). exif_data_load_data treats `d`
             * as starting at the Exif header, and reads IFD0 count at
             * d+6+offset relative to the TIFF start. Place n there if room. */
            /* d+6 corresponds to our TIFF start (buf+6). The count is at
             * (buf + 6) + ifd0_offset. */
            if (ifd0_offset + 2 <= tiff_len) {
                unsigned char *np = buf + 6 + ifd0_offset;
                if (intel) {
                    np[0] = (unsigned char)(n & 0xff);
                    np[1] = (unsigned char)((n >> 8) & 0xff);
                } else {
                    np[0] = (unsigned char)((n >> 8) & 0xff);
                    np[1] = (unsigned char)(n & 0xff);
                }
            }

            /* Drive the synthesized structure through the direct public API —
             * this is the H3 reach: IFD1-offset reads with carved offset/n. */
            ExifData *image = exif_data_new_from_data(buf, (unsigned int)total);

            /* Metamorphic / oracle: the byte order the library settled on must
             * match the mark we wrote, for any correct implementation that
             * accepted the header. Only check when parsing succeeded. */
            if (image) {
                ExifByteOrder got = exif_data_get_byte_order(image);
                ExifByteOrder want = intel ? EXIF_BYTE_ORDER_INTEL
                                           : EXIF_BYTE_ORDER_MOTOROLA;
                if (got != want) {
                    fprintf(stderr,
                            "[oracle:byteorder] header mark says %s but "
                            "exif_data_get_byte_order returned %s\n",
                            intel ? "II" : "MM",
                            got == EXIF_BYTE_ORDER_INTEL ? "II" : "MM");
                    std::abort();
                }
            }

            exercise(image);
            free(buf);
        }
    }

    return 0;
}