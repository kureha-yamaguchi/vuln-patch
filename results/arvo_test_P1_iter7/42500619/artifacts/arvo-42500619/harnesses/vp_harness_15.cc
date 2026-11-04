#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Extract all MakerNote tags (drive the loaded mnote state like the ref harness) */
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

static void drive(ExifData *image) {
    if (!image) return;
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

/* little-endian writers for the TIFF/IFD scaffold */
static void put16(unsigned char *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void put32(unsigned char *p, uint32_t v) {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* ----- ANCHOR: feed the PoC bytes to the API exactly like the reference harness ----- */
    {
        ExifData *image = exif_data_new_from_data(data, size);
        drive(image);
    }

    /* ----- EXPLORE H6: build a vendor-identified MakerNote container in-harness, ----- */
    /*        drive the SAME fuzz bytes through interpret_maker_note via the dispatcher   */
    /*        with an attacker-chosen MakerNote data offset (offset_mnote) that diverges  */
    /*        from where the MakerNote payload actually sits.                             */
    if (size >= 8) {
        /* carve the controlling fields from the fuzz bytes (give libFuzzer the full range) */
        uint32_t mnote_off = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                             ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
        uint16_t mnote_count_field = (uint16_t)(data[4] | (data[5] << 8));
        uint8_t vendor_sel = data[6];

        /* The remaining bytes form the MakerNote payload (vendor magic + tags). */
        const uint8_t *payload = data + 7;
        size_t payload_len = size - 7;

        /* Choose a vendor magic prefix so a specific loader claims the entry.
         * Each prefix is spliced in front of the fuzz payload so the fuzzer starts
         * inside a real vendor dialect; offset divergence is what we actually probe. */
        static const unsigned char apple_magic[]  = { 'A','p','p','l','e',' ','i','O','S',0 };
        static const unsigned char olymp_magic[]  = { 'O','L','Y','M','P',0 };
        static const unsigned char fuji_magic[]   = { 'F','U','J','I','F','I','L','M' };
        static const unsigned char canon_magic[]  = { 0,0 }; /* canon id is heuristic on tag/ifd */

        const unsigned char *magic;
        size_t magic_len;
        switch (vendor_sel & 3) {
            case 0: magic = apple_magic; magic_len = sizeof(apple_magic); break;
            case 1: magic = olymp_magic; magic_len = sizeof(olymp_magic); break;
            case 2: magic = fuji_magic;  magic_len = sizeof(fuji_magic);  break;
            default: magic = canon_magic; magic_len = sizeof(canon_magic); break;
        }

        /* Build the MakerNote entry data = magic + payload */
        size_t mn_data_len = magic_len + payload_len;
        if (mn_data_len > 0 && mn_data_len < 0xfff0) {
            unsigned char *mn_data = (unsigned char *)malloc(mn_data_len);
            if (mn_data) {
                memcpy(mn_data, magic, magic_len);
                if (payload_len) memcpy(mn_data + magic_len, payload, payload_len);

                /*
                 * Assemble a minimal EXIF/TIFF/IFD0 image with one MAKER_NOTE entry.
                 * Layout (little endian):
                 *   [0..5]   "Exif\0\0"
                 *   [6..7]   "II"
                 *   [8..9]   0x002a
                 *   [10..13] IFD0 offset (= 8, relative to TIFF base @ offset 6)
                 *   TIFF base is at file offset 6.
                 *   IFD0 @ tiff+8:
                 *     count(2) = 1
                 *     entry(12): tag=0x927c, fmt=UNDEFINED(7), comps=mn_data_len,
                 *                value-offset = (attacker-controlled) mnote_off
                 *     next-ifd(4) = 0
                 *   MakerNote payload placed at a FIXED location; mnote_off is carved
                 *   from the fuzz bytes so it may or may not match that location.
                 */
                const size_t exif_hdr = 6;          /* "Exif\0\0" */
                const size_t tiff_base = exif_hdr;  /* TIFF starts here */
                const size_t ifd0_rel = 8;          /* IFD0 relative to tiff_base */
                const size_t ifd0_abs = tiff_base + ifd0_rel;
                const size_t ifd0_size = 2 + 12 * 1 + 4; /* count + 1 entry + next */
                const size_t mn_place_abs = ifd0_abs + ifd0_size; /* where we really put data */
                const size_t mn_place_rel = mn_place_abs - tiff_base;

                size_t total = mn_place_abs + mn_data_len;
                if (total < 0x10000) {
                    unsigned char *img = (unsigned char *)calloc(1, total);
                    if (img) {
                        memcpy(img, "Exif\0\0", 6);
                        memcpy(img + exif_hdr, "II", 2);
                        put16(img + exif_hdr + 2, 0x002a);
                        put32(img + exif_hdr + 4, (uint32_t)ifd0_rel);

                        unsigned char *ifd = img + ifd0_abs;
                        put16(ifd, 1); /* one entry */
                        unsigned char *ent = ifd + 2;
                        put16(ent + 0, 0x927c);            /* EXIF_TAG_MAKER_NOTE */
                        put16(ent + 2, 7);                 /* UNDEFINED format */
                        put32(ent + 4, (uint32_t)mn_data_len); /* components */

                        /*
                         * Value offset: normally mn_place_rel. We instead splice the
                         * attacker-controlled mnote_off so offset_mnote diverges from
                         * the real data placement. Fold in the real location sometimes
                         * so the entry parser still accepts it and the loader runs.
                         */
                        uint32_t use_off;
                        if (mnote_off & 1)
                            use_off = (uint32_t)mn_place_rel;  /* valid-ish placement */
                        else
                            use_off = mnote_off;               /* fully attacker-chosen */
                        put32(ent + 8, use_off);

                        put32(ifd + 2 + 12, 0); /* next IFD = 0 */

                        /* place the real MakerNote data at mn_place_abs */
                        memcpy(img + mn_place_abs, mn_data, mn_data_len);

                        /* Also stir the carved tag-count field into the payload head
                         * so the loader's tcount parsing is exercised with fuzz range. */
                        if (mn_data_len >= 2 && (vendor_sel & 4)) {
                            put16(img + mn_place_abs + (magic_len < mn_data_len ? magic_len : 0),
                                  mnote_count_field);
                        }

                        ExifData *image2 = exif_data_new_from_data(img, (unsigned int)total);
                        drive(image2);
                        free(img);
                    }
                }
                free(mn_data);
            }
        }
    }

    return 0;
}