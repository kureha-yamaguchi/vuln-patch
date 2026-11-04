#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H4: mnote_canon_entry_count_values sibling route.
 *
 * Route: build a Canon-dialect EXIF container in the harness so that
 * interpret_maker_note() selects the Canon loader (exif_mnote_data_canon_*),
 * then drive exif_mnote_data_get_value() -> mnote_canon_entry_get_value()
 * -> mnote_canon_entry_count_values(), which calls exif_get_short(entry->data)
 * and MIN(entry->size - 2, val)/2 on attacker-shaped entry data/size.
 *
 * This is a different innermost caller of exif_get_sshort than the Apple
 * loader's load-time over-read, reached through the post-load value getter.
 *
 * The fuzz bytes own the Canon MakerNote body (tag count, entry tags,
 * formats, components, offsets), so the fuzzer can produce Canon entries
 * whose data/size violate the "entry->data has >= 2 bytes and size >= 2"
 * assumption of mnote_canon_entry_count_values.
 */

/* Little-endian helpers for building the TIFF/EXIF container. */
static void put16(unsigned char *p, unsigned v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32(unsigned char *p, unsigned v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

/* EXIF MakerNote tag id. */
#ifndef EXIF_TAG_MAKER_NOTE
#define EXIF_TAG_MAKER_NOTE 0x927c
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /*
     * ---- Route 1: anchored reference-compatible path ----------------------
     * Feed the raw (data,size) exactly as the reference harness does, so the
     * recorded Apple PoC still reaches its site when mutated; but we primarily
     * use this to populate the generic parse & value-getter machinery that the
     * Canon path below also exercises. We deliberately keep the Canon route as
     * the distinct contribution.
     */

    /*
     * ---- Route 2 (distinct): Canon MakerNote value-getter route ----------
     *
     * We splice the fuzz bytes into a Canon MakerNote body inside a full EXIF
     * container. The Canon identifier keys off the MakerNote content and the
     * camera make, so we lay down a plausible Canon IFD structure and let the
     * fuzzer own the interior bytes (tag count and per-entry fields), which is
     * where the count-values over-read lives.
     */
    {
        /* Carve a MakerNote body payload from the fuzz input. */
        const unsigned char *mn_payload = data;
        unsigned int mn_payload_len = (unsigned int)size;
        if (mn_payload_len > 4096) mn_payload_len = 4096;

        /*
         * Build a TIFF/EXIF blob:
         *   "Exif\0\0" (6)  +  TIFF header (II, 0x2a, IFD0 off=8)  +
         *   IFD0 with 2 entries:
         *     - Make (0x010f) ASCII "Canon\0"
         *     - MakerNote (0x927c) UNDEFINED, points to Canon MakerNote body
         *
         * The Canon MakerNote body itself is: a 2-byte entry count followed by
         * 12-byte entries (Canon IFD format), and we let the fuzzer own that
         * region so entry tags / formats / sizes come from the input. This is
         * what mnote_canon_entry_count_values trusts.
         */
        static const char kMake[] = "Canon\0";       /* 6 bytes incl NUL */
        const unsigned mkLen = 6;

        /* Layout offsets (relative to start of TIFF header, i.e. after "Exif\0\0"). */
        /* TIFF header: 8 bytes. IFD0 at offset 8. */
        const unsigned tiff_ifd0 = 8;
        /* IFD0: 2 count + 2*12 entries + 4 next = 2 + 24 + 4 = 30 bytes. */
        const unsigned ifd0_entries = 2;
        const unsigned ifd0_size = 2 + ifd0_entries * 12 + 4;
        const unsigned make_off = tiff_ifd0 + ifd0_size;        /* Make string */
        const unsigned mn_off = make_off + mkLen;               /* MakerNote body */

        const unsigned tiff_total = mn_off + mn_payload_len;
        const unsigned total = 6 + tiff_total;

        unsigned char *blob = (unsigned char *)malloc(total ? total : 1);
        if (blob) {
            memset(blob, 0, total);

            /* "Exif\0\0" */
            memcpy(blob, "Exif\0\0", 6);
            unsigned char *tiff = blob + 6;

            /* TIFF header: little-endian */
            tiff[0] = 'I';
            tiff[1] = 'I';
            put16(tiff + 2, 0x002a);
            put32(tiff + 4, tiff_ifd0);

            /* IFD0 */
            unsigned char *ifd0 = tiff + tiff_ifd0;
            put16(ifd0, ifd0_entries);

            /* Entry 0: Make (0x010f), ASCII (2), count=mkLen, value offset */
            unsigned char *e0 = ifd0 + 2;
            put16(e0 + 0, 0x010f);          /* tag Make */
            put16(e0 + 2, 2);               /* ASCII */
            put32(e0 + 4, mkLen);           /* components */
            put32(e0 + 8, make_off);        /* offset to string */

            /* Entry 1: MakerNote (0x927c), UNDEFINED (7), count=mn_payload_len */
            unsigned char *e1 = ifd0 + 2 + 12;
            put16(e1 + 0, EXIF_TAG_MAKER_NOTE);
            put16(e1 + 2, 7);               /* UNDEFINED */
            put32(e1 + 4, mn_payload_len);  /* components / byte count */
            put32(e1 + 8, mn_off);          /* offset to MakerNote body */

            /* next IFD = 0 */
            put32(ifd0 + 2 + ifd0_entries * 12, 0);

            /* Make string */
            memcpy(tiff + make_off, kMake, mkLen);

            /* MakerNote body: fuzzer-owned bytes. This is the region whose
             * tag count and per-entry fields the Canon loader trusts and that
             * mnote_canon_entry_count_values reads with exif_get_short. */
            if (mn_payload_len)
                memcpy(tiff + mn_off, mn_payload, mn_payload_len);

            ExifData *ed = exif_data_new_from_data(blob, total);
            if (ed) {
                /* Reach the Canon value-interpretation path: iterate the
                 * MakerNote entries and request their values, which dispatches
                 * through mnote_canon_entry_get_value ->
                 * mnote_canon_entry_count_values -> exif_get_short(entry->data). */
                ExifMnoteData *mn = exif_data_get_mnote_data(ed);
                if (mn) {
                    int num = exif_mnote_data_count(mn);
                    for (int i = 0; i < num; ++i) {
                        char vbuf[1024];
                        /* This call walks into the Canon count-values code. */
                        exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                    }
                }
                exif_data_unref(ed);
            }

            free(blob);
        }
    }

    /*
     * ---- Route 1 (kept, after the distinct route) ------------------------
     * Also feed the raw bytes verbatim, preserving the reference harness's
     * byte-to-API mapping so a mutated Apple PoC still has a home. On the
     * FIXED build this runs fully; on the vulnerable build the Canon route
     * above has already exercised the new innermost site first.
     */
    {
        ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
        if (image) {
            ExifMnoteData *mn = exif_data_get_mnote_data(image);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num; ++i) {
                    char buf[1024];
                    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
                }
            }
            exif_data_unref(image);
        }
    }

    return 0;
}