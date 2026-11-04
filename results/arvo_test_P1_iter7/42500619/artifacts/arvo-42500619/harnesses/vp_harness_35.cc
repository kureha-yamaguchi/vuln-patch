#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H4: exif_mnote_data_canon_load
 *
 * Route: build a Canon-identified EXIF/TIFF container in-harness, then feed it
 * to exif_data_new_from_data(). interpret_maker_note() will detect "Canon" via
 * exif_mnote_data_canon_identify() and dispatch into exif_mnote_data_canon_load,
 * which trusts n->offset (derived from the MakerNote entry's data offset) vs
 * buf_size exactly the way the apple loader does. The fuzzer owns the maker-note
 * data offset, the tag count short, and the per-entry 12-byte records.
 *
 * We ALSO keep the reference harness's raw byte-to-API mapping as a second pass
 * so the recorded PoC (which crashes exif_mnote_data_apple_load) still reaches
 * the API verbatim and the PoC seed remains valid.
 */

static void drive_generic(ExifData *image) {
    if (!image) return;
    exif_data_get_mnote_data(image);
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char buf[1024];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        }
    }
    unsigned char *obuf = nullptr;
    unsigned int osz = 0;
    exif_data_save_data(image, &obuf, &osz);
    free(obuf);
    exif_data_fix(image);
}

/* little-endian helpers for assembling the container */
static void put16(unsigned char *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void put32(unsigned char *p, uint32_t v) {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /* ---- Pass 1: anchored verbatim mapping (keeps the PoC valid) ---- */
    {
        ExifData *image = exif_data_new_from_data(data, size);
        if (image) {
            drive_generic(image);
            exif_data_unref(image);
        }
    }

    /* ---- Pass 2: H4 Canon container, fuzzer owns offset/tcount/entries ---- */
    /*
     * Carve controlling fields from the fuzz bytes:
     *   b0,b1 : maker-note data offset (relative to TIFF start, i.e. n->offset
     *           is derived from this entry's value_offset; attacker-controlled)
     *   b2,b3 : tag count short that will be written at the start of the
     *           maker-note blob (exif_get_short(buf+datao))
     *   rest  : raw payload spliced into the maker-note region (per-entry
     *           12-byte records and whatever else the loader walks)
     *
     * Give libFuzzer the whole range on these fields - do NOT clamp.
     */
    if (size >= 4) {
        const uint16_t mn_off   = (uint16_t)(data[0] | (data[1] << 8));
        const uint16_t mn_tcnt  = (uint16_t)(data[2] | (data[3] << 8));
        const uint8_t *payload  = data + 4;
        size_t payload_len      = size - 4;

        /*
         * TIFF layout (Intel / little-endian):
         *
         *   "Exif\0\0"                       6 bytes  (EXIF header)
         *   "II" 0x2a00 off=0x00000008       8 bytes  (TIFF header @ +6)
         *   IFD0:
         *     count = 2
         *     entry[0] = Make        (ASCII) -> "Canon\0"
         *     entry[1] = MakerNote   (UNDEFINED) -> maker-note blob
         *     next-IFD = 0
         *   Make string data
         *   MakerNote blob (fuzzer-controlled)
         *
         * All offsets below are relative to the TIFF start (the byte after the
         * 6-byte "Exif\0\0" header), which is what exif stores as offset_mnote.
         */

        const char *make_str = "Canon";
        const uint32_t make_len = 6; /* "Canon\0" */

        /* Offsets within the TIFF block (base = start of "II..."). */
        const uint32_t tiff_hdr   = 8;                 /* "II",0x2a,ifd0_off */
        const uint32_t ifd0_off   = 8;                 /* IFD0 right after hdr */
        const uint32_t ifd0_count = 2;
        const uint32_t ifd0_size  = 2 + ifd0_count * 12 + 4; /* count+entries+next */
        const uint32_t make_off   = ifd0_off + ifd0_size;
        const uint32_t mn_blob_off = make_off + make_len;

        /* Build a maker-note blob. The loader does datao = 6 + n->offset, so the
         * region it walks starts near the stored offset. We write the fuzzer's
         * tag count short at the front and splice the payload after it. */
        size_t mn_blob_len = 2 + payload_len;
        if (mn_blob_len < 2) mn_blob_len = 2;

        /* total TIFF size */
        size_t tiff_len = mn_blob_off + mn_blob_len;
        size_t total = 6 + tiff_len;

        /* keep per-input work bounded */
        if (total <= (1u << 20)) {
            unsigned char *b = (unsigned char *)malloc(total);
            if (b) {
                memset(b, 0, total);

                /* EXIF header */
                memcpy(b, "Exif\0\0", 6);
                unsigned char *t = b + 6; /* TIFF base */

                /* TIFF header */
                t[0] = 'I'; t[1] = 'I';
                put16(t + 2, 0x002a);
                put32(t + 4, ifd0_off);

                /* IFD0 */
                unsigned char *ifd = t + ifd0_off;
                put16(ifd, (uint16_t)ifd0_count);

                /* entry[0]: Make (tag 0x010f), ASCII (format 2) */
                unsigned char *e0 = ifd + 2;
                put16(e0 + 0, 0x010f);      /* tag Make */
                put16(e0 + 2, 2);           /* ASCII */
                put32(e0 + 4, make_len);    /* components */
                put32(e0 + 8, make_off);    /* value offset */

                /* entry[1]: MakerNote (tag 0x927c), UNDEFINED (format 7) */
                unsigned char *e1 = ifd + 2 + 12;
                put16(e1 + 0, 0x927c);      /* tag MakerNote */
                put16(e1 + 2, 7);           /* UNDEFINED */
                put32(e1 + 4, (uint32_t)mn_blob_len); /* components = length */

                /*
                 * Fuzzer owns the MakerNote's stored value offset. This feeds
                 * directly into offset_mnote -> n->offset, the untrusted value
                 * the Canon loader trusts against buf_size. We offset the real
                 * blob by mn_blob_off but let the fuzzer skew the stored offset
                 * so datao = 6 + n->offset can point anywhere.
                 */
                put32(e1 + 8, (uint32_t)(mn_blob_off + (int16_t)mn_off));

                /* next IFD = 0 */
                put32(ifd + 2 + 12 * ifd0_count, 0);

                /* Make data */
                memcpy(t + make_off, make_str, 5);
                t[make_off + 5] = 0;

                /* MakerNote blob: fuzzer tag count + payload */
                unsigned char *mn = t + mn_blob_off;
                put16(mn, mn_tcnt);
                if (payload_len) memcpy(mn + 2, payload, payload_len);

                ExifData *cimg = exif_data_new_from_data(b, (unsigned int)total);
                if (cimg) {
                    drive_generic(cimg);
                    exif_data_unref(cimg);
                }
                free(b);
            }
        }
    }

    return 0;
}