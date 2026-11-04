#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H2: exif_mnote_data_pentax_load sibling route.
 *
 * We construct a full EXIF/TIFF blob in the harness so that interpret_maker_note
 * selects the Pentax loader (exif_mnote_data_pentax_identify), and we drive the
 * untrusted n->offset (derived from the MakerNote IFD entry's data offset) plus
 * the variant-detection bytes (AOC\0 / QVC\0 / v1), byte order, and the tag-count
 * short straight from the fuzz input. These are precisely the fields that
 * exif_mnote_data_pentax_load trusts to be consistent with buf_size.
 *
 * Layout we emit (Intel byte order TIFF):
 *   [0..5]   "Exif\0\0"            (ExifHeader)
 *   [6..7]   "II"                  (byte order)
 *   [8..9]   0x2a 0x00             (magic 0x002a)
 *   [10..13] IFD0 offset = 8       (points 8 bytes past TIFF header = file[14+8])
 *
 * TIFF body starts at file offset 6 (d+6 in exif_data_load_data).
 *   tiff[8..9]   entry count = 1
 *   tiff[10..21] entry 0:
 *       tag    = 0x927C (EXIF_TAG_MAKER_NOTE)
 *       format = 7 (UNDEFINED)
 *       count  = <maker note length>
 *       offset = <offset of maker note bytes within TIFF body>
 *   tiff[22..25] next-IFD offset = 0
 *
 * The MakerNote content itself begins with variant bytes we carve from the fuzz
 * input. Critically, data->priv->offset_mnote is set from the MakerNote entry's
 * data offset, so by choosing the entry offset and the maker-note length we
 * control n->offset independently of buf_size.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 16)
        return 0;

    /* Carve controlling fields. */
    /* mnote_entry_offset: value written as the MakerNote entry's data offset.
       This becomes data->priv->offset_mnote -> n->offset in the pentax loader. */
    uint32_t mnote_entry_offset =
        (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

    /* mnote_len: declared length (count) of the MakerNote UNDEFINED entry. */
    uint16_t mnote_len = (uint16_t)(data[4] | (data[5] << 8));

    /* variant selector: 0=AOC, 1=QVC, 2=v1(neither). */
    uint8_t variant = data[6] % 3;

    /* order bytes for AOC/QVC sub-detection (buf[datao+4], buf[datao+5]). */
    uint8_t ob0 = data[7];
    uint8_t ob1 = data[8];

    /* tag count short placed where the loader reads it. */
    uint16_t tcount = (uint16_t)(data[9] | (data[10] << 8));

    /* The remaining fuzz bytes become the raw MakerNote payload tail. */
    const uint8_t *tail = data + 11;
    size_t tail_len = size - 11;

    /* Build the EXIF blob. */
    /* TIFF body layout:
       body[0..1]  = "II"
       body[2..3]  = 0x2a 0x00
       body[4..7]  = IFD0 offset (we use 8)
       body[8..9]  = entry count (1)
       body[10..21]= entry (12 bytes)
       body[22..25]= next IFD offset (0)
       body[26...] = MakerNote raw bytes
       The whole file = "Exif\0\0" + TIFF body. */

    const uint32_t ifd0_off = 8;
    const uint32_t mnote_body_off = 26; /* offset within TIFF body of mnote start */

    /* Compose a MakerNote region. The pentax loader reads at datao = 6 + n->offset
       within the full 'd' buffer that exif_mnote_data_load receives (which is
       d+6, i.e. the TIFF body). We emit a reasonable mnote payload header and
       splice the variant bytes; the fuzzer owns the rest. */
    unsigned char mnote[512];
    size_t mnote_sz = 0;
    memset(mnote, 0, sizeof(mnote));

    /* Variant magic. */
    if (variant == 0) {
        memcpy(mnote, "AOC\0", 4);
        mnote[4] = ob0;
        mnote[5] = ob1;
        mnote_sz = 6;
    } else if (variant == 1) {
        memcpy(mnote, "QVC\0", 4);
        mnote[4] = ob0;
        mnote[5] = ob1;
        mnote_sz = 6;
    } else {
        /* v1: typically starts with 0x00 0x1b per the comment. */
        mnote[0] = 0x00;
        mnote[1] = 0x1b;
        mnote_sz = 2;
    }

    /* Tag count short right after the variant header. */
    mnote[mnote_sz + 0] = (unsigned char)(tcount & 0xff);
    mnote[mnote_sz + 1] = (unsigned char)((tcount >> 8) & 0xff);
    mnote_sz += 2;

    /* Append some fuzz-controlled tail bytes as entry data. */
    size_t copy = tail_len;
    if (copy > sizeof(mnote) - mnote_sz)
        copy = sizeof(mnote) - mnote_sz;
    memcpy(mnote + mnote_sz, tail, copy);
    mnote_sz += copy;

    /* Assemble the TIFF body. */
    size_t body_sz = mnote_body_off + mnote_sz;
    unsigned char *body = (unsigned char *)malloc(body_sz);
    if (!body)
        return 0;
    memset(body, 0, body_sz);

    /* Byte order + magic + IFD0 offset. */
    body[0] = 'I';
    body[1] = 'I';
    body[2] = 0x2a;
    body[3] = 0x00;
    body[4] = (unsigned char)(ifd0_off & 0xff);
    body[5] = (unsigned char)((ifd0_off >> 8) & 0xff);
    body[6] = (unsigned char)((ifd0_off >> 16) & 0xff);
    body[7] = (unsigned char)((ifd0_off >> 24) & 0xff);

    /* IFD0: entry count = 1. */
    body[8] = 0x01;
    body[9] = 0x00;

    /* Entry 0 at body[10]. */
    unsigned char *e = body + 10;
    /* tag = EXIF_TAG_MAKER_NOTE = 0x927C */
    e[0] = 0x7c;
    e[1] = 0x92;
    /* format = 7 (UNDEFINED) */
    e[2] = 0x07;
    e[3] = 0x00;
    /* component count (length of the undefined blob). */
    {
        uint32_t cnt = mnote_len;
        e[4] = (unsigned char)(cnt & 0xff);
        e[5] = (unsigned char)((cnt >> 8) & 0xff);
        e[6] = (unsigned char)((cnt >> 16) & 0xff);
        e[7] = (unsigned char)((cnt >> 24) & 0xff);
    }
    /* data offset: this is what ultimately feeds offset_mnote / n->offset.
       We let the fuzzer fully own it to make datao=6+n->offset inconsistent. */
    e[8]  = (unsigned char)(mnote_entry_offset & 0xff);
    e[9]  = (unsigned char)((mnote_entry_offset >> 8) & 0xff);
    e[10] = (unsigned char)((mnote_entry_offset >> 16) & 0xff);
    e[11] = (unsigned char)((mnote_entry_offset >> 24) & 0xff);

    /* next IFD offset at body[22] = 0 (already zeroed). */

    /* Place the actual MakerNote bytes at mnote_body_off so that, when the entry
       offset happens to be consistent, the data pointer lands on our variant
       header. When the fuzzer makes it inconsistent, we exercise the bug. */
    memcpy(body + mnote_body_off, mnote, mnote_sz);

    /* Full file = "Exif\0\0" + body. */
    size_t file_sz = 6 + body_sz;
    unsigned char *file = (unsigned char *)malloc(file_sz);
    if (!file) {
        free(body);
        return 0;
    }
    memcpy(file, "Exif\0\0", 6);
    memcpy(file + 6, body, body_sz);
    free(body);

    /* Drive the public API: this reaches exif_data_load_data ->
       interpret_maker_note -> exif_mnote_data_pentax_identify ->
       exif_mnote_data_pentax_new -> exif_mnote_data_load ->
       exif_mnote_data_pentax_load with our attacker-chosen offset/variant. */
    ExifData *ed = exif_data_new_from_data(file, (unsigned int)file_sz);
    if (ed) {
        /* Exercise the loaded maker-note (pentax dialect) value extraction,
           a route distinct from the apple path. */
        ExifMnoteData *mn = exif_data_get_mnote_data(ed);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char buf[256];
                exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
            }
        }
        exif_data_unref(ed);
    }

    free(file);
    return 0;
}