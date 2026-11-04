#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Extract all MakerNote tags */
static void mnote_dump(ExifData *data) {
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char buf[1024];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        }
    }
}

static void dump_value(ExifEntry *entry, void *user_data) {
    char buf[1024];
    exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
    exif_content_foreach_entry(content, dump_value, NULL);
}

static void data_dump(ExifData *data) {
    exif_data_foreach_content(data, data_func, NULL);
}

/*
 * H4 route: deliver the same EXIF/TIFF bytes wrapped in a JPEG APP1
 * marker container, so exif_data_load_data takes the JPEG marker-scan
 * branch (no leading 'Exif' header) instead of the raw-header branch.
 *
 * Container we build in the harness:
 *   0xFF 0xD8            JPEG_MARKER_SOI
 *   0xFF 0xE1            JPEG_MARKER_APP1
 *   <2-byte length>      fuzzer-controlled (carved from input)
 *   'Exif' 0x00 0x00     ExifHeader (required so the APP1 branch 'break's)
 *   <TIFF / MakerNote>   the rest of the fuzz bytes
 *
 * The APP1 length field is the controlling value: exif_data_load_data
 * does ds = len - 2 after reading it, so a small/odd len drives the
 * length-trust arithmetic that feeds the unchecked maker-note load.
 * We hand the fuzzer the whole 16-bit range for it.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Anchor path: feed the raw PoC bytes to the API exactly as the
     * reference harness does, so the recorded PoC still reaches the
     * known site through exif_data_new_from_data(data, size). */
    {
        ExifData *image = exif_data_new_from_data(data, size);
        if (image) {
            exif_data_get_mnote_data(image);
            data_dump(image);
            mnote_dump(image);
            unsigned char *buf = NULL;
            unsigned int sz = 0;
            exif_data_save_data(image, &buf, &sz);
            free(buf);
            exif_data_fix(image);
            exif_data_unref(image);
        }
    }

    /* Exploration path (H4): build a JPEG APP1-wrapped container.
     * Carve a 16-bit APP1 length from the first two fuzz bytes, then
     * splice the remaining fuzz bytes as the inner EXIF/TIFF body. */
    if (size >= 2) {
        unsigned int app1_len = ((unsigned int)data[0] << 8) | data[1];
        const uint8_t *tiff = data + 2;
        size_t tiff_size = size - 2;

        /* Assemble: SOI, APP1, len, ExifHeader, then the fuzz TIFF body. */
        static const unsigned char ExifHdr[6] = {'E','x','i','f',0,0};
        size_t hdr = 2 /*SOI*/ + 2 /*APP1*/ + 2 /*len*/ + 6 /*ExifHeader*/;
        size_t total = hdr + tiff_size;

        unsigned char *jpeg = (unsigned char *)malloc(total);
        if (jpeg) {
            size_t p = 0;
            jpeg[p++] = 0xFF; jpeg[p++] = 0xD8;          /* SOI */
            jpeg[p++] = 0xFF; jpeg[p++] = 0xE1;          /* APP1 */
            jpeg[p++] = (unsigned char)(app1_len >> 8);  /* fuzzer owned */
            jpeg[p++] = (unsigned char)(app1_len & 0xff);
            memcpy(jpeg + p, ExifHdr, 6); p += 6;
            if (tiff_size) memcpy(jpeg + p, tiff, tiff_size);

            ExifData *image = exif_data_new_from_data(jpeg, (unsigned int)total);
            if (image) {
                exif_data_get_mnote_data(image);
                data_dump(image);
                mnote_dump(image);
                unsigned char *obuf = NULL;
                unsigned int osz = 0;
                exif_data_save_data(image, &obuf, &osz);
                free(obuf);
                exif_data_fix(image);
                exif_data_unref(image);
            }
            free(jpeg);
        }
    }

    return 0;
}