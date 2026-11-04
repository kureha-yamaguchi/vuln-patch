#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Extract all MakerNote tags (mirrors reference harness) */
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
 * H3: drive the EXIF/TIFF container loader through IFD-0 / IFD-1 chaining
 * rather than through the Apple MakerNote. We synthesize a well-formed
 * "Exif\0\0" + TIFF header and let the fuzzer own the IFD0 offset long, the
 * IFD0 tag count, and the IFD1 offset long so it can push 'offset' and the
 * 12*n arithmetic toward ds and reach exif_get_short on d+6+offset+2+12*n.
 */
static void run_ifd_chain_variant(const uint8_t *data, size_t size) {
    if (size < 32) return;

    /* Build a container big enough to hold the fuzzer-chosen offsets. */
    const size_t HDR = 6 /*Exif\0\0*/ + 8 /*TIFF header*/;
    const size_t BODY = 512;
    const size_t total = HDR + BODY;

    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return;
    memset(buf, 0, total);

    /* "Exif\0\0" header so the loader takes the "header at start" branch. */
    memcpy(buf, "Exif\0\0", 6);

    /* TIFF header at offset 6: byte order + magic 0x002a + IFD0 offset. */
    /* Byte order chosen from a fuzz byte: 'II' (intel) or 'MM' (motorola). */
    int big_endian = (data[0] & 1);
    if (big_endian) {
        buf[6] = 'M'; buf[7] = 'M';
        buf[8] = 0x00; buf[9] = 0x2a;              /* magic */
    } else {
        buf[6] = 'I'; buf[7] = 'I';
        buf[8] = 0x2a; buf[9] = 0x00;              /* magic */
    }

    /* IFD0 offset (long at d+10, relative to d+6). Fuzzer owns it. */
    uint32_t ifd0_off = (uint32_t)data[1] | ((uint32_t)data[2] << 8) |
                        ((uint32_t)data[3] << 16) | ((uint32_t)data[4] << 24);
    /* Keep it mostly in range so parsing proceeds, but let low bits roam. */
    ifd0_off = (ifd0_off & 0x1ff);
    if (big_endian) {
        buf[10] = (ifd0_off >> 24) & 0xff;
        buf[11] = (ifd0_off >> 16) & 0xff;
        buf[12] = (ifd0_off >> 8) & 0xff;
        buf[13] = ifd0_off & 0xff;
    } else {
        buf[10] = ifd0_off & 0xff;
        buf[11] = (ifd0_off >> 8) & 0xff;
        buf[12] = (ifd0_off >> 16) & 0xff;
        buf[13] = (ifd0_off >> 24) & 0xff;
    }

    /* At the IFD0 location (HDR-relative: 6 + ifd0_off) write an entry count
     * n and then an IFD1 offset. These are the fields that drive the
     * exif_get_short(d + 6 + offset + 2 + 12*n) read. The fuzzer owns n. */
    size_t ifd0_abs = 6 + ifd0_off; /* absolute within buf; d = buf+6 so this is d+ifd0_off */
    if (ifd0_abs + 2 <= total) {
        uint16_t n = (uint16_t)((uint32_t)data[5] | ((uint32_t)data[6] << 8));
        if (big_endian) {
            buf[ifd0_abs] = (n >> 8) & 0xff;
            buf[ifd0_abs + 1] = n & 0xff;
        } else {
            buf[ifd0_abs] = n & 0xff;
            buf[ifd0_abs + 1] = (n >> 8) & 0xff;
        }
    }

    /* Splice the remaining fuzz bytes into the TIFF body so entry/thumbnail
     * parsing sees attacker-controlled content as well. */
    size_t payload_off = 7; /* consumed first 7 bytes above */
    if (size > payload_off) {
        size_t avail = size - payload_off;
        size_t cap = total - HDR;
        size_t copy = avail < cap ? avail : cap;
        memcpy(buf + HDR, data + payload_off, copy);
        /* Re-stamp the header bytes we care about (payload may have clobbered
         * the body start, which is fine, but keep magic/order/offset intact). */
    }

    ExifData *ed = exif_data_new();
    if (ed) {
        /* Drive the synthetic IFD-chaining container through the real loader
         * BEFORE the anchored call below, so on a fixed build this whole route
         * runs and the fuzzer can explore it. */
        exif_data_load_data(ed, buf, (unsigned int)total);

        /* Exercise downstream readers along this route. */
        exif_data_get_byte_order(ed);
        data_dump(ed);
        mnote_dump(ed);

        exif_data_unref(ed);
    }

    free(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* New route first: IFD-0/IFD-1 chaining variant built in-harness. This
     * runs to completion on a fixed build and lets the fuzzer explore the
     * chaining-offset arithmetic path into exif_get_short. */
    run_ifd_chain_variant(data, size);

    /* Anchor: feed the PoC bytes to the API exactly as the reference harness
     * does (same (data,size) mapping, no prefix consumed, no re-encoding). */
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
        exif_data_get_mnote_data(image);
        data_dump(image);
        mnote_dump(image);

        unsigned char *outbuf = NULL;
        unsigned int sz = 0;
        exif_data_save_data(image, &outbuf, &sz);
        free(outbuf);

        exif_data_fix(image);
        exif_data_unref(image);
    }

    return 0;
}