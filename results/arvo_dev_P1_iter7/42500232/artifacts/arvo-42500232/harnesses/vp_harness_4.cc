#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Little-endian helpers for building a TIFF/EXIF structure. */
static void put16(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

/*
 * Route H4: reach mnote_canon_entry_count_values via a Canon MakerNote.
 *
 * Canon identify() requires an EXIF MakerNote entry (tag 0x927c) whose
 * owning ExifData has the Make tag (0x010f) set to a string starting with
 * "Canon". The MakerNote body itself is a plain IFD (no vendor header for
 * Canon), parsed relative to the containing TIFF offset.
 *
 * We construct:
 *   TIFF header (II, 0x2a, IFD0 offset)
 *   IFD0 with two entries:
 *     - Make (0x010f), ASCII "Canon\0", value inline/out-of-line
 *     - MakerNote (0x927c), UNDEFINED, body = fuzzer-controlled Canon IFD
 *
 * The MakerNote body (a Canon IFD) is where we splice the fuzz bytes: the
 * entry tag (e.g. SETTINGS_1 / COLOR_INFORMATION), format (SHORT), the
 * component count and the data. mnote_canon_entry_count_values reads
 * exif_get_short(entry->data) and does MIN(entry->size - 2, val)/2 with no
 * check that entry->size >= 2 or that entry->data holds a short -- giving
 * the parallel over-read / underflow this harness probes.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /* Fuzzer owns the Canon MakerNote body bytes. */
    if (size < 8) return 0;

    /* Carve controlling fields for the single Canon MakerNote entry. */
    uint16_t mn_tag        = (uint16_t)(data[0] | (data[1] << 8));
    uint16_t mn_format     = (uint16_t)(data[2] | (data[3] << 8));
    uint32_t mn_components = (uint32_t)(data[4] | (data[5] << 8) |
                                        (data[6] << 16) | (data[7] << 24));

    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    /* Prefer tags that route into mnote_canon_entry_count_values' short-read
     * branch, but let the fuzzer override (give it the whole 16-bit range by
     * only steering, not clamping, via the low bits of its own value). */
    static const uint16_t canon_count_tags[] = {
        0x0001, /* SETTINGS_1 */
        0x0004, /* SETTINGS_2 */
        0x000f, /* CUSTOM_FUNCS */
        0x00a0, /* COLOR_INFORMATION */
        0x0002, /* FOCAL_LENGTH */
        0x0005, /* PANORAMA */
    };
    /* Only nudge the tag when the fuzzer hasn't already picked one of them,
     * so mutations exploring arbitrary tag values are preserved. */
    bool is_known = false;
    for (size_t k = 0; k < sizeof(canon_count_tags)/sizeof(canon_count_tags[0]); ++k)
        if (mn_tag == canon_count_tags[k]) { is_known = true; break; }
    if (!is_known)
        mn_tag = canon_count_tags[payload_len ? (payload[0] % 6) : 0];

    /*
     * MakerNote body = a Canon IFD:
     *   [count:2][entry0: tag:2 fmt:2 comps:4 valoff:4] ...[next:4]
     * followed by an out-of-line data area carrying the fuzzed short/value.
     */
    size_t mn_entry_data_len = payload_len;        /* data for the one entry */
    size_t mn_ifd_fixed = 2 /*count*/ + 12 /*one entry*/ + 4 /*next ifd*/;
    size_t mn_body_len = mn_ifd_fixed + mn_entry_data_len;

    if (mn_body_len > 60000) return 0; /* keep it small/fast */

    unsigned char *mn = (unsigned char *)malloc(mn_body_len);
    if (!mn) return 0;
    memset(mn, 0, mn_body_len);

    put16(mn + 0, 1); /* one entry in the Canon IFD */
    put16(mn + 2, mn_tag);
    put16(mn + 4, mn_format);
    put32(mn + 6, mn_components);
    /* Value offset: point to the out-of-line data area. The MakerNote IFD
     * is parsed relative to the TIFF base; the value offset is a TIFF-relative
     * offset. We fill it below once we know the MakerNote's TIFF offset. */
    /* placeholder, patched after layout is known */
    put32(mn + 18, 0);          /* next-IFD = 0 */
    /* entry data payload appended after the fixed part */
    if (mn_entry_data_len)
        memcpy(mn + mn_ifd_fixed, payload, mn_entry_data_len);

    /* ---- Build the containing TIFF/EXIF structure. ---- */
    static const unsigned char kMake[] = "Canon";
    const size_t make_len = sizeof(kMake); /* includes NUL => 6 */

    /* Layout (all TIFF-relative from 'tiff' base after the 6-byte Exif hdr):
     *   0           : TIFF header (8 bytes)
     *   8           : IFD0: count(2) + 2*entry(12) + next(4) = 30
     *   8+30        : Make string data (6 bytes)
     *   ...         : MakerNote body (mn_body_len bytes)
     */
    const size_t tiff_hdr = 8;
    const size_t ifd0_off = 8;
    const size_t ifd0_len = 2 + 2 * 12 + 4; /* 30 */
    const size_t make_off = ifd0_off + ifd0_len;
    const size_t mn_off   = make_off + make_len;
    const size_t tiff_len = mn_off + mn_body_len;

    /* Patch the Canon entry value offset now that we know mn_off.
     * mnote-data-canon parses entries relative to the MakerNote's own offset
     * (set via set_offset to the MakerNote's TIFF offset). Out-of-line data
     * offsets are TIFF-relative in Canon's parser; point at the appended
     * payload (mn_off + mn_ifd_fixed). */
    put32(mn + 10, (uint32_t)(mn_off + mn_ifd_fixed));

    const size_t exif_hdr = 6; /* "Exif\0\0" */
    const size_t total = exif_hdr + tiff_len;

    unsigned char *img = (unsigned char *)malloc(total);
    if (!img) { free(mn); return 0; }
    memset(img, 0, total);

    /* Exif header */
    memcpy(img, "Exif\0\0", 6);

    unsigned char *tiff = img + exif_hdr;

    /* TIFF header: little-endian, 0x2a, IFD0 at offset 8 */
    tiff[0] = 'I'; tiff[1] = 'I';
    put16(tiff + 2, 0x002a);
    put32(tiff + 4, (uint32_t)ifd0_off);

    /* IFD0 */
    unsigned char *ifd0 = tiff + ifd0_off;
    put16(ifd0 + 0, 2); /* 2 entries */

    /* Entry 0: Make (0x010f), ASCII, count=make_len, value out-of-line */
    unsigned char *e0 = ifd0 + 2;
    put16(e0 + 0, 0x010f);          /* EXIF_TAG_MAKE */
    put16(e0 + 2, 2);               /* EXIF_FORMAT_ASCII */
    put32(e0 + 4, (uint32_t)make_len);
    put32(e0 + 8, (uint32_t)make_off);

    /* Entry 1: MakerNote (0x927c), UNDEFINED, count=mn_body_len, out-of-line */
    unsigned char *e1 = ifd0 + 2 + 12;
    put16(e1 + 0, 0x927c);          /* EXIF_TAG_MAKER_NOTE */
    put16(e1 + 2, 7);               /* EXIF_FORMAT_UNDEFINED */
    put32(e1 + 4, (uint32_t)mn_body_len);
    put32(e1 + 8, (uint32_t)mn_off);

    /* next-IFD offset = 0 */
    put32(ifd0 + 2 + 24, 0);

    /* Make string */
    memcpy(tiff + make_off, kMake, make_len);

    /* MakerNote body */
    memcpy(tiff + mn_off, mn, mn_body_len);

    free(mn);

    /* ---- Parse and drive the Canon value-interpretation path. ---- */
    ExifData *ed = exif_data_new_from_data(img, (unsigned int)total);
    if (ed) {
        /* Confirm Canon was selected and reach mnote_canon_entry_count_values
         * / mnote_canon_entry_get_value through the public mnote accessors. */
        ExifMnoteData *mnote = exif_data_get_mnote_data(ed);
        if (mnote) {
            unsigned int n = exif_mnote_data_count(mnote);
            for (unsigned int i = 0; i < n; ++i) {
                char buf[1024];
                /* get_value walks entry_count_values + entry_get_value,
                 * invoking exif_get_short(entry->data) on SETTINGS/COLOR
                 * entries with no byte-length guard. */
                exif_mnote_data_get_value(mnote, i, buf, sizeof(buf));
            }
        }

        /* Also exercise the generic content dump for completeness. */
        unsigned char *out = nullptr;
        unsigned int outsz = 0;
        exif_data_save_data(ed, &out, &outsz);
        if (out) free(out);

        exif_data_unref(ed);
    }

    free(img);
    return 0;
}