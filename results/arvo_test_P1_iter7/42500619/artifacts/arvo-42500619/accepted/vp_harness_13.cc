#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Little-endian helpers for building the TIFF/IFD scaffold. */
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
 * H5: Fuji MakerNote loader.
 *
 * We build an EXIF/TIFF container (Intel byte order) with a single IFD0 entry:
 * the MakerNote tag (0x927c), UNDEFINED format, pointing at a blob that begins
 * with the "FUJIFILM" magic so exif_mnote_data_fuji_identify() selects the Fuji
 * loader. The Fuji loader computes datao = 6 + n->offset, then
 * datao += exif_get_long(buf + datao + 8), i.e. a second attacker-controlled
 * offset is added before the overflow check -- the sibling of the Apple path.
 *
 * The fuzzer owns: the MakerNote payload length, the 4-byte intra-note offset
 * at bytes [8..11] of the Fuji note, the tag count, and the entries that follow.
 * We give libFuzzer the whole range of those fields (no clamping).
 *
 * The PoC byte-to-API mapping is preserved: we also feed the raw (data,size)
 * to exif_data_new_from_data() so the recorded Apple PoC still reaches its
 * crash site unchanged.
 */

static void exercise(ExifData *image) {
    if (!image) return;
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char buf[1024];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        }
    }
    unsigned char *obuf = NULL;
    unsigned int osz = 0;
    exif_data_save_data(image, &obuf, &osz);
    free(obuf);
    exif_data_fix(image);
    exif_data_unref(image);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /* ---- Route 1: preserve the reference harness's exact mapping. ----
     * The recorded Apple PoC must still reach its crash site unchanged.
     */
    {
        ExifData *image = exif_data_new_from_data(data, size);
        exercise(image);
    }

    /* ---- Route 2 (H5): build a Fuji-identified MakerNote scaffold. ----
     * Carve the controlling fields from the fuzz bytes.
     */
    if (size < 8) return 0;

    /* Carve controlling fields (give the fuzzer the full ranges). */
    uint32_t fuji_intra_off = ((uint32_t)data[0]) |
                              ((uint32_t)data[1] << 8) |
                              ((uint32_t)data[2] << 16) |
                              ((uint32_t)data[3] << 24);
    uint16_t fuji_tcount = (uint16_t)(data[4] | (data[5] << 8));
    /* Extra offset that gets added inside the Fuji loader (buf+datao+8). */
    uint32_t fuji_extra_off = ((uint32_t)data[6]) | ((uint32_t)data[7] << 8);

    const unsigned char *payload = data + 8;
    size_t payload_len = size - 8;

    /* Build the Fuji MakerNote blob.
     * Layout the Fuji loader expects:
     *   [0..7]   "FUJIFILM"
     *   [8..11]  long: added to datao (datao = 6 + n->offset; datao += thislong)
     *   then at the resulting datao: short tcount, then 12-byte entries.
     *
     * We place a header then append fuzz-controlled bytes so the second
     * offset addition and tcount can point reads around the buffer.
     */
    size_t note_hdr = 12;
    /* Reserve space for the magic/offset header plus a small entry table plus
     * the fuzz payload as overflowable content. */
    size_t entries_bytes = (size_t)fuji_tcount * 12;
    if (entries_bytes > 4096) entries_bytes = 4096; /* keep allocation bounded */
    size_t note_len = note_hdr + 2 /*tcount*/ + entries_bytes + payload_len;
    if (note_len > 60000) note_len = 60000;

    unsigned char *note = (unsigned char *)malloc(note_len);
    if (!note) return 0;
    memset(note, 0, note_len);

    memcpy(note, "FUJIFILM", 8);
    /* The 4-byte long at offset 8 of the note (relative to datao+8). */
    put32(note + 8, fuji_extra_off);

    /* After the header, write the tag count and let fuzz bytes fill entries. */
    put16(note + 12, fuji_tcount);
    {
        size_t avail = note_len - 14;
        size_t cp = payload_len;
        if (cp > avail) cp = avail;
        if (cp) memcpy(note + 14, payload, cp);
    }

    /* ---- Build the surrounding EXIF/TIFF/IFD0 container. ----
     *   6 bytes: "Exif\0\0"
     *   TIFF header (8 bytes): "II", 0x002a, IFD0 offset = 8
     *   IFD0: 1 entry (MakerNote), next-IFD = 0
     *   MakerNote entry points to the note blob.
     */
    const size_t exif_hdr = 6;
    const size_t tiff_base = exif_hdr;      /* TIFF data starts here */
    const size_t ifd0_off = 8;              /* relative to tiff_base */
    const size_t ifd0_entries = 1;
    const size_t ifd0_size = 2 + ifd0_entries * 12 + 4; /* count + entries + next */
    const size_t note_tiff_off = ifd0_off + ifd0_size;  /* note data (rel tiff_base) */

    size_t total = exif_hdr + ifd0_off + ifd0_size + note_len;

    unsigned char *img = (unsigned char *)malloc(total);
    if (!img) { free(note); return 0; }
    memset(img, 0, total);

    /* Exif header */
    memcpy(img, "Exif\0\0", 6);

    unsigned char *tiff = img + tiff_base;
    /* TIFF header: Intel byte order */
    tiff[0] = 'I'; tiff[1] = 'I';
    put16(tiff + 2, 0x002a);
    put32(tiff + 4, (uint32_t)ifd0_off);

    /* IFD0 */
    unsigned char *ifd0 = tiff + ifd0_off;
    put16(ifd0, (uint16_t)ifd0_entries);
    unsigned char *entry = ifd0 + 2;
    /* MakerNote tag 0x927c, format UNDEFINED(7), count = note_len */
    put16(entry + 0, 0x927c);
    put16(entry + 2, 7 /* EXIF_FORMAT_UNDEFINED */);
    put32(entry + 4, (uint32_t)note_len);
    /* value offset (relative to tiff_base) points at note data.
     * fuji_intra_off is folded in so the fuzzer controls n->offset. */
    put32(entry + 8, (uint32_t)(note_tiff_off + (fuji_intra_off & 0xffff)));
    /* next IFD = 0 */
    put32(ifd0 + 2 + ifd0_entries * 12, 0);

    /* MakerNote blob */
    memcpy(tiff + note_tiff_off, note, note_len);

    free(note);

    {
        ExifData *image = exif_data_new_from_data(img, (unsigned int)total);
        exercise(image);
    }

    free(img);
    return 0;
}