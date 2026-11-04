#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-mnote-data.h>
#include <libexif/exif-mem.h>

// Internal mnote constructors/identify not in the public umbrella header;
// declare the ones we reach that are listed in the reachable region.
extern "C" {
ExifMnoteData *exif_mnote_data_apple_new(ExifMem *mem);
int exif_mnote_data_apple_identify(const ExifData *ed, const ExifEntry *e);
void exif_mnote_data_set_byte_order(ExifMnoteData *d, ExifByteOrder o);
void exif_mnote_data_set_offset(ExifMnoteData *d, unsigned int o);
void exif_mnote_data_log(ExifMnoteData *d, ExifLog *log);
void exif_mnote_data_load(ExifMnoteData *d, const unsigned char *buf,
                          unsigned int buf_size);
}

/*
 * Build a minimal EXIF container that selects the Apple iOS MakerNote
 * dialect, with the maker-note offset, tag count and per-entry words
 * carved from the fuzz input so libExif's apple loader sees an
 * offset-vs-buffer-size inconsistency it is forced to trust.
 *
 * Layout we emit:
 *   "Exif\0\0"            (6 bytes EXIF header)
 *   "II*\0"              (TIFF, Intel byte order, magic 0x2a)
 *   IFD0 offset = 8
 *   IFD0: 1 entry
 *     tag 0x927c (MakerNote), format UNDEFINED (7), count = mnlen,
 *     data offset = pointer to maker-note blob
 *   next-IFD offset = 0
 *   MakerNote blob: "Apple iOS\0\0\0" + "II" order + tcount + entries...
 */
static void put16le(unsigned char *p, uint16_t v) {
    p[0] = v & 0xff;
    p[1] = (v >> 8) & 0xff;
}
static void put32le(unsigned char *p, uint32_t v) {
    p[0] = v & 0xff;
    p[1] = (v >> 8) & 0xff;
    p[2] = (v >> 16) & 0xff;
    p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    /* ---- Route 1: pass the fuzz bytes unchanged (anchor the PoC). ---- */
    {
        ExifData *image = exif_data_new_from_data(data, size);
        if (image) {
            exif_data_get_mnote_data(image);
            exif_data_fix(image);
            exif_data_unref(image);
        }
    }

    /*
     * ---- Route 2: build an Apple-dialect container in the harness and
     * splice controlling fields from the fuzz bytes, so the fuzzer starts
     * inside the right dialect and controls d->offset / tcount / per-entry
     * words directly.
     */
    if (size >= 12) {
        /* Carve controlling fields. */
        uint16_t mnote_offset_field = (uint16_t)(data[0] | (data[1] << 8));
        uint16_t tcount = (uint16_t)(data[2] | (data[3] << 8));
        /* Clamp tcount only to keep the built file a sane length; leave
         * the loader free to see large/inconsistent values from the
         * spliced maker-note offset field instead. */
        uint16_t built_entries = (uint16_t)(tcount & 0x3f);

        const uint8_t *payload = data + 4;
        size_t payload_len = size - 4;

        /* Maker-note internal structure the apple loader walks starts at
         * ofs = d->offset + 6, then uses buf[ofs+12..15] + entries. We
         * build: [magic 12][order 'II' 2][pad 10][tcount 2][entries 12*n]. */
        /* Lay out the maker-note blob. */
        size_t mn_entries_bytes = (size_t)built_entries * 12;
        /* Internal header length before entries: the loader does
         * ofs = d->offset + 6; checks buf[ofs+12], buf[ofs+13] (order),
         * reads tcount at ofs+14, then ofs += 16 to reach entries.
         * We want a self-consistent blob at d->offset = 0, plus the
         * ability to splice a hostile d->offset. */
        /* Blob internal offset 0 corresponds to the apple ofs-6 origin. */
        /* We need at least 16 (ofs area) + entries + some data. */
        size_t mn_internal = 16 + mn_entries_bytes + 64;
        unsigned char *mn = (unsigned char *)calloc(1, mn_internal + 64);
        if (!mn) return 0;

        /* Apple magic occupies the first bytes of the maker-note tag data
         * so exif_mnote_data_apple_identify matches. */
        memcpy(mn, "Apple iOS\0\0\0", 12);

        /* The apple loader looks at buf[ofs+12..13] for order where
         * ofs = d->offset + 6 and buf is the WHOLE EXIF/APP1 buffer.
         * Keeping d->offset consistent is the normal path; the fuzzer can
         * break it with mnote_offset_field. For the built self-consistent
         * copy we place the order marker where ofs lands for a benign
         * offset; but we intentionally let the maker-note entry's data
         * offset (which becomes offset_mnote -> d->offset) be hostile.
         */
        /* Fill order + tcount at the location the loader expects assuming
         * the maker-note tag's own data-offset is used verbatim: this is
         * the part the fuzzer mutates, so just emit some plausible bytes. */
        if (mn_internal > 16) {
            /* place 'II' and tcount near the start so that modest offsets
             * still land within the blob */
            mn[12] = 'I'; mn[13] = 'I';
            put16le(mn + 14, built_entries);
            for (uint16_t i = 0; i < built_entries; i++) {
                unsigned char *e = mn + 16 + (size_t)i * 12;
                /* tag, format, components, data-offset carved from payload */
                size_t base = (size_t)i * 8;
                if (base + 8 <= payload_len) {
                    put16le(e + 0, (uint16_t)(payload[base] | (payload[base + 1] << 8)));
                    put16le(e + 2, (uint16_t)(payload[base + 2] | (payload[base + 3] << 8)));
                    put32le(e + 4, (uint32_t)(payload[base + 4] | (payload[base + 5] << 8) |
                                              (payload[base + 6] << 16) | (payload[base + 7] << 24)));
                } else {
                    put16le(e + 0, 1);
                    put16le(e + 2, 2);
                    put32le(e + 4, 4);
                }
            }
        }

        /* Now assemble the full EXIF buffer. */
        const unsigned char exif_hdr[6] = {'E','x','i','f',0,0};
        const unsigned char tiff[8] = {'I','I', 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00};

        size_t ifd_count_off = 6 + 8;            /* after TIFF header */
        size_t ifd_entry_off = ifd_count_off + 2;
        size_t ifd_next_off  = ifd_entry_off + 12;
        size_t mn_off        = ifd_next_off + 4;
        size_t total = mn_off + mn_internal;

        unsigned char *full = (unsigned char *)calloc(1, total + 64);
        if (!full) { free(mn); return 0; }

        memcpy(full, exif_hdr, 6);
        memcpy(full + 6, tiff, 8);
        put16le(full + ifd_count_off, 1); /* one IFD0 entry */

        /* MakerNote entry: tag 0x927c, format UNDEFINED(7), count=mn_internal,
         * value offset = mn_off - 6 (TIFF-relative). */
        unsigned char *ent = full + ifd_entry_off;
        put16le(ent + 0, 0x927c);
        put16le(ent + 2, 7); /* UNDEFINED */
        put32le(ent + 4, (uint32_t)mn_internal);
        /* TIFF offsets are relative to byte 6 (after "Exif\0\0"). */
        put32le(ent + 8, (uint32_t)(mn_off - 6));

        put32le(full + ifd_next_off, 0); /* no IFD1 */

        memcpy(full + mn_off, mn, mn_internal);

        /* Parse the built container through the public API: this drives
         * interpret_maker_note -> apple identify -> apple load with our
         * controlled fields. */
        ExifData *image = exif_data_new_from_data(full, (unsigned int)total);
        if (image) {
            ExifMnoteData *mnd = exif_data_get_mnote_data(image);

            /* ---- Route 2b: NEW route — re-drive the same whole buffer
             * through a freshly constructed Apple mnote object with an
             * ATTACKER-CHOSEN offset spliced from the fuzz bytes, exercising
             * exif_mnote_data_apple_new / set_byte_order / set_offset / load
             * directly (functions no accepted harness calls). This forces
             * the ofs = d->offset + 6 arithmetic with an offset the parser
             * would never have produced. */
            ExifMem *mem = exif_mem_new_default();
            if (mem) {
                ExifMnoteData *amn = exif_mnote_data_apple_new(mem);
                if (amn) {
                    exif_mnote_data_log(amn, NULL);
                    exif_mnote_data_set_byte_order(amn, EXIF_BYTE_ORDER_INTEL);
                    /* hostile offset straight from fuzz bytes, unclamped */
                    exif_mnote_data_set_offset(amn, (unsigned int)mnote_offset_field);
                    /* Feed the whole built buffer as the maker-note buffer;
                     * the apple loader trusts d->offset against buf_size. */
                    exif_mnote_data_load(amn, full, (unsigned int)total);
                    /* Also try feeding only the maker-note blob, a smaller
                     * buffer that makes large offsets wrap/overflow. */
                    exif_mnote_data_set_offset(amn, (unsigned int)(mnote_offset_field ^ tcount));
                    exif_mnote_data_load(amn, mn, (unsigned int)mn_internal);
                    exif_mnote_data_unref(amn);
                }
                exif_mem_unref(mem);
            }

            if (mnd) {
                int num = exif_mnote_data_count(mnd);
                for (int i = 0; i < num; i++) {
                    char vb[256];
                    exif_mnote_data_get_value(mnd, i, vb, sizeof(vb));
                }
            }
            exif_data_unref(image);
        }

        free(full);
        free(mn);
    }

    return 0;
}