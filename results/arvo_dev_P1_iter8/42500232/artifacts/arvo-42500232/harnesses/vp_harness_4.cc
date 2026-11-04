#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H3 harness: drive the SAME EXIF/TIFF-IFD offset-chain bytes into the
 * region through a DIFFERENT public entry point than exif_data_new_from_data:
 * the streaming loader (exif_loader_write / exif_loader_get_data), which also
 * reaches exif_data_load_data -> exif_get_short on file-controlled offsets.
 *
 * The container is built in-harness: a fixed Exif header + TIFF header so the
 * library takes the IFD-walk branch immediately, with the IFD0 offset / entry
 * count / IFD1-offset fields carved from the fuzz bytes and left unclamped so
 * the fuzzer can violate the "trust-the-file-offset" bound at
 *   n = exif_get_short(d + 6 + offset)
 *   offset = exif_get_long(d + 6 + offset + 2 + 12*n)
 */

static const unsigned char kExifHeader[6] = { 'E', 'x', 'i', 'f', 0, 0 };

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need a few control bytes plus some payload. */
    if (size < 8)
        return 0;

    /* Carve controlling fields from the first bytes. */
    const unsigned char byte_order = data[0] & 1;        /* II vs MM */
    const unsigned int ifd0_off =
        ((unsigned int)data[1]) | ((unsigned int)data[2] << 8);
    const unsigned int entry_n =
        ((unsigned int)data[3]) | ((unsigned int)data[4] << 8);
    const unsigned int ifd1_off =
        ((unsigned int)data[5]) | ((unsigned int)data[6] << 8);

    const uint8_t *payload = data + 7;
    size_t payload_len = size - 7;

    /*
     * Build a TIFF block:
     *   [0..1]  byte order "II" or "MM"
     *   [2..3]  0x002a
     *   [4..7]  IFD0 offset (fuzzer-controlled)
     *   then the attacker payload, into which we splice entry count / IFD1 ptr
     *   at the offsets the parser will compute, so the IFD walk lands near the
     *   capped ds boundary.
     */
    size_t tiff_len = 8 + payload_len;
    unsigned char *tiff = (unsigned char *)malloc(tiff_len);
    if (!tiff)
        return 0;

    if (byte_order) {
        tiff[0] = 'I'; tiff[1] = 'I';
        tiff[2] = 0x2a; tiff[3] = 0x00;
        tiff[4] = (unsigned char)(ifd0_off & 0xff);
        tiff[5] = (unsigned char)((ifd0_off >> 8) & 0xff);
        tiff[6] = 0x00; tiff[7] = 0x00;
    } else {
        tiff[0] = 'M'; tiff[1] = 'M';
        tiff[2] = 0x00; tiff[3] = 0x2a;
        tiff[4] = 0x00; tiff[5] = 0x00;
        tiff[6] = (unsigned char)((ifd0_off >> 8) & 0xff);
        tiff[7] = (unsigned char)(ifd0_off & 0xff);
    }

    memcpy(tiff + 8, payload, payload_len);

    /*
     * Splice the IFD0 entry count (a short) at the offset the parser reads:
     * d points at tiff (TIFF start); the IFD short is read at d + offset.
     * In exif_data_load_data d = <after Exif header>, so the TIFF block is d.
     * Writing entry_n there makes the 12*n walk land where we want.
     */
    if (ifd0_off + 2 <= tiff_len) {
        if (byte_order) {
            tiff[ifd0_off]     = (unsigned char)(entry_n & 0xff);
            tiff[ifd0_off + 1] = (unsigned char)((entry_n >> 8) & 0xff);
        } else {
            tiff[ifd0_off]     = (unsigned char)((entry_n >> 8) & 0xff);
            tiff[ifd0_off + 1] = (unsigned char)(entry_n & 0xff);
        }
    }

    /* Splice the IFD1 offset long near the computed position. */
    size_t ifd1_ptr_pos = (size_t)ifd0_off + 2 + 12 * (size_t)entry_n;
    if (ifd1_ptr_pos + 4 <= tiff_len) {
        if (byte_order) {
            tiff[ifd1_ptr_pos]     = (unsigned char)(ifd1_off & 0xff);
            tiff[ifd1_ptr_pos + 1] = (unsigned char)((ifd1_off >> 8) & 0xff);
            tiff[ifd1_ptr_pos + 2] = 0;
            tiff[ifd1_ptr_pos + 3] = 0;
        } else {
            tiff[ifd1_ptr_pos]     = 0;
            tiff[ifd1_ptr_pos + 1] = 0;
            tiff[ifd1_ptr_pos + 2] = (unsigned char)((ifd1_off >> 8) & 0xff);
            tiff[ifd1_ptr_pos + 3] = (unsigned char)(ifd1_off & 0xff);
        }
    }

    /* Assemble the full EXIF blob: Exif header + TIFF block. */
    size_t blob_len = 6 + tiff_len;
    unsigned char *blob = (unsigned char *)malloc(blob_len);
    if (!blob) {
        free(tiff);
        return 0;
    }
    memcpy(blob, kExifHeader, 6);
    memcpy(blob + 6, tiff, tiff_len);
    free(tiff);

    /*
     * NEW ROUTE: feed these bytes through the streaming loader entry point
     * (exif_loader_write + exif_loader_get_data), not exif_data_new_from_data.
     * This reaches exif_data_load_data -> exif_get_short via a different public
     * caller. Split the write into two chunks to exercise the loader's state
     * machine for reassembly.
     */
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        size_t half = blob_len / 2;
        exif_loader_write(loader, blob, (unsigned int)half);
        if (half < blob_len)
            exif_loader_write(loader, blob + half,
                              (unsigned int)(blob_len - half));

        ExifData *image = exif_loader_get_data(loader);
        if (image) {
            /* Drive the parsed state a little further than the ref harness. */
            exif_data_get_mnote_data(image);
            exif_data_fix(image);
            exif_data_unref(image);
        }
        exif_loader_unref(loader);
    }

    free(blob);
    return 0;
}