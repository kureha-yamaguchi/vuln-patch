#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Exercise the parsed ExifData the same way the reference harness does. */
static void exercise(ExifData *image) {
    if (!image) return;
    exif_data_get_mnote_data(image);
    {
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char buf[1024];
                exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
            }
        }
    }
    unsigned char *buf = NULL;
    unsigned int sz = 0;
    exif_data_save_data(image, &buf, &sz);
    free(buf);
    exif_data_fix(image);
    exif_data_unref(image);
}

/* Build a minimal EXIF/TIFF/IFD0 container whose single MakerNote (tag 0x927c,
 * UNDEFINED) is identified as Pentax/Casio, so interpret_maker_note picks
 * exif_mnote_data_pentax_new and calls exif_mnote_data_pentax_load.
 *
 * The fuzzer owns: the MakerNote data-entry offset (becomes n->offset via
 * offset_mnote), the variant header ("AOC\0"/"QVC\0"/neither), the two
 * order/version bytes, the tag-count short, and the entry words. These feed
 * the datao = 6 + n->offset trust and the tag-count/entry arithmetic that the
 * apple-site root cause also violates.
 */
static ExifData *build_pentax(const uint8_t *data, size_t size) {
    /* We need some fuzz bytes to carve the controlling fields. */
    if (size < 8) return NULL;

    /* Carve controlling fields directly from the fuzz input; give libFuzzer
     * the full range (no clamping to "safe" offsets). */
    const uint16_t mnote_val_offset =
        (uint16_t)(data[0] | ((uint16_t)data[1] << 8)); /* raw TIFF value offset */
    const uint8_t variant_sel = data[2];                /* selects AOC/QVC/v1 */

    /* The MakerNote payload itself is just the remaining fuzz bytes; the
     * Pentax loader walks into it using the (attacker) offset above. */
    const uint8_t *payload = data + 3;
    size_t payload_len = size - 3;

    /* --- Assemble the TIFF block (everything after the 6-byte EXIF header) ---
     *
     * Layout (Intel byte order):
     *   [0..1]   "II"
     *   [2..3]   0x002a
     *   [4..7]   IFD0 offset (= 8)
     *   [8..9]   entry count (= 1)
     *   [10..21] IFD0 entry 0: MakerNote (tag 0x927c, fmt UNDEFINED=7)
     *   [22..25] next-IFD offset (= 0)
     *   [26.. ]  MakerNote data (the Pentax payload)
     *
     * The MakerNote entry's value-offset field is attacker-controlled
     * (mnote_val_offset), which becomes data->priv->offset_mnote -> n->offset.
     * Its "components" (byte count) we set to the real payload length so that
     * the IFD parser hands the full payload region to interpret_maker_note.
     */

    const uint32_t ifd0_off = 8;
    const uint32_t mnote_data_tiff_off = 26; /* where payload lives in TIFF block */

    size_t tiff_size = mnote_data_tiff_off + payload_len;
    size_t total = 6 /*EXIF header*/ + tiff_size;

    unsigned char *b = (unsigned char *)malloc(total);
    if (!b) return NULL;
    memset(b, 0, total);

    /* EXIF header */
    memcpy(b, "Exif\0\0", 6);
    unsigned char *t = b + 6; /* TIFF base (offsets are relative to here) */

    /* TIFF header, Intel */
    t[0] = 'I'; t[1] = 'I';
    t[2] = 0x2a; t[3] = 0x00;
    t[4] = (unsigned char)(ifd0_off & 0xff);
    t[5] = (unsigned char)((ifd0_off >> 8) & 0xff);
    t[6] = (unsigned char)((ifd0_off >> 16) & 0xff);
    t[7] = (unsigned char)((ifd0_off >> 24) & 0xff);

    /* IFD0: one entry */
    unsigned char *ifd = t + ifd0_off;
    ifd[0] = 0x01; ifd[1] = 0x00; /* count = 1 */

    unsigned char *e = ifd + 2;
    /* tag 0x927c (MakerNote) */
    e[0] = 0x7c; e[1] = 0x92;
    /* format 7 = UNDEFINED */
    e[2] = 0x07; e[3] = 0x00;
    /* components = payload length (byte count of the UNDEFINED value) */
    {
        uint32_t comp = (uint32_t)payload_len;
        e[4] = (unsigned char)(comp & 0xff);
        e[5] = (unsigned char)((comp >> 8) & 0xff);
        e[6] = (unsigned char)((comp >> 16) & 0xff);
        e[7] = (unsigned char)((comp >> 24) & 0xff);
    }
    /* value/offset: attacker-controlled. Normally this should point at
     * mnote_data_tiff_off; we XOR in the low fuzz bits so the fuzzer can
     * both reach the real payload AND drift the stored offset_mnote. */
    {
        uint32_t voff = mnote_data_tiff_off ^ (uint32_t)mnote_val_offset;
        /* Keep at least one reachable value so parsing proceeds often, but
         * let the fuzzer push it wherever it likes via mnote_val_offset. */
        e[8]  = (unsigned char)(voff & 0xff);
        e[9]  = (unsigned char)((voff >> 8) & 0xff);
        e[10] = (unsigned char)((voff >> 16) & 0xff);
        e[11] = (unsigned char)((voff >> 24) & 0xff);
    }

    /* next IFD offset = 0 */
    unsigned char *nxt = e + 12;
    nxt[0] = nxt[1] = nxt[2] = nxt[3] = 0;

    /* MakerNote payload region */
    unsigned char *p = t + mnote_data_tiff_off;

    /* Lay down a Pentax/Casio variant header at the START of the payload so
     * exif_mnote_data_pentax_identify selects pentax_new. The loader then
     * re-reads the header at datao = 6 + n->offset (which the fuzzer may have
     * shifted), exercising the offset-vs-buffer trust. */
    if (payload_len >= 8) {
        switch (variant_sel & 0x03) {
            case 0: memcpy(p, "AOC\0", 4); break;  /* Pentax v2/v3 */
            case 1: memcpy(p, "QVC\0", 4); break;  /* Casio v2 */
            default: /* v1: leave as-is / let fuzz bytes drive */ break;
        }
        /* order/version marker bytes + a tag-count short, then fuzz payload */
        p[4] = (payload_len > 4) ? payload[4 % payload_len] : 'I';
        p[5] = (payload_len > 5) ? payload[5 % payload_len] : 'I';
        /* copy remaining fuzz bytes over the tail so entry words are owned
         * by the fuzzer */
        size_t copy_from = 6;
        if (payload_len > copy_from) {
            memcpy(p + copy_from, payload + copy_from, payload_len - copy_from);
        }
    } else {
        /* too short for a header: just drop the fuzz bytes in */
        memcpy(p, payload, payload_len);
    }

    ExifData *image = exif_data_new_from_data(b, (unsigned int)total);
    free(b);
    return image;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* ANCHOR: feed the raw bytes exactly as the reference harness does, so the
     * recorded PoC still drives the original parse path unchanged. */
    {
        ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
        exercise(image);
    }

    /* EXPLORE: build a Pentax/Casio MakerNote container from the fuzz bytes
     * and drive it through the same public parse API, steering execution into
     * exif_mnote_data_pentax_load with an attacker-controlled n->offset and
     * tag-count/entry fields (sibling hypothesis H2). */
    {
        ExifData *image = build_pentax(data, size);
        exercise(image);
    }

    return 0;
}