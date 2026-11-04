#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H2: exif_mnote_data_canon_load sibling of the Apple maker-note overflow.
 *
 * Route: exif_data_new_from_data(data,size) -> exif_data_load_data ->
 *        interpret_maker_note -> exif_mnote_data_canon_identify (matches) ->
 *        exif_mnote_data_canon_load -> exif_get_short(buf + datao) /
 *        entry walk at o += 12.
 *
 * The Canon loader trusts n->offset in datao = 6 + n->offset and walks
 * entries with CHECKOVERFLOW guards that bound tcount but still derive
 * datao/o from the file-controlled maker-note IFD entry offset. We build a
 * minimal EXIF/TIFF container whose IFD0 holds a MakerNote (tag 0x927c)
 * entry that exif_mnote_data_canon_identify accepts, and splice fuzz bytes
 * into the maker-note body (tag count, per-entry format/components/offsets)
 * so the fuzzer owns the controlling fields.
 *
 * exif_mnote_data_canon_identify keys off the "Canon" camera make string
 * (EXIF_TAG_MAKE = 0x010f) rather than a magic in the note itself, so we
 * also emit a Make tag reading "Canon".
 *
 * We intentionally do NOT clamp the attacker-controlled fields: the whole
 * question is whether the offset-relative reads stay in bounds.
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
    /* Need a little headroom for the maker-note body fuzz payload. */
    if (size < 4)
        return 0;

    /* Carve a couple of controlling knobs from the head, then use the rest
     * verbatim as the MakerNote body (where the Canon loader reads
     * tag-count and per-entry offsets). */
    const uint8_t *payload = data;
    unsigned int payload_len = (unsigned int)size;

    /* The "Canon" make string (NUL terminated, padded to even length). */
    static const char make_str[] = "Canon";
    const unsigned int make_len = (unsigned int)sizeof(make_str); /* incl NUL = 6 */

    /*
     * Layout we construct:
     *
     *   [0..5]   "Exif\0\0"        (ExifHeader)
     *   [6..]    TIFF data, byte order II (Intel):
     *            +0  "II"
     *            +2  0x002a
     *            +4  IFD0 offset = 8
     *            +8  IFD0:
     *                  count = 2 entries
     *                  entry A: Make (0x010f), ASCII(2), comp=make_len,
     *                           valueoffset -> make string
     *                  entry B: MakerNote (0x927c), UNDEFINED(7),
     *                           comp=mnote_len, valueoffset -> mnote body
     *                  next IFD offset = 0
     *            Make string bytes
     *            MakerNote body (fuzz payload)
     */

    const unsigned int tiff_base = 6; /* offset of TIFF start inside buffer */

    /* MakerNote body is the fuzz payload, bounded to a sane size. */
    unsigned int mnote_len = payload_len;
    if (mnote_len > 0xffff - 256)
        mnote_len = 0xffff - 256;

    /* IFD0 geometry */
    const unsigned int ifd_off = 8;              /* relative to TIFF base */
    const unsigned int num_entries = 2;
    const unsigned int entries_bytes = num_entries * 12;
    /* IFD = count(2) + entries + nextIFD(4) */
    const unsigned int ifd_bytes = 2 + entries_bytes + 4;

    const unsigned int make_data_off = ifd_off + ifd_bytes; /* rel TIFF base */
    const unsigned int mnote_data_off = make_data_off + make_len;

    const unsigned int tiff_size = mnote_data_off + mnote_len;
    const unsigned int total = tiff_base + tiff_size;

    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf)
        return 0;
    memset(buf, 0, total);

    /* Exif header */
    memcpy(buf, "Exif\0\0", 6);

    unsigned char *t = buf + tiff_base;

    /* TIFF header (Intel byte order) */
    t[0] = 'I';
    t[1] = 'I';
    put16le(t + 2, 0x002a);
    put32le(t + 4, ifd_off);

    /* IFD0 */
    unsigned char *ifd = t + ifd_off;
    put16le(ifd, (uint16_t)num_entries);
    unsigned char *e = ifd + 2;

    /* Entry A: Make (0x010f), ASCII (format 2), components = make_len */
    put16le(e + 0, 0x010f);
    put16le(e + 2, 2); /* ASCII */
    put32le(e + 4, make_len);
    /* value does not fit in 4 bytes -> offset (relative to TIFF base) */
    put32le(e + 8, make_data_off);
    e += 12;

    /* Entry B: MakerNote (0x927c), UNDEFINED (format 7), comps = mnote_len */
    put16le(e + 0, 0x927c);
    put16le(e + 2, 7); /* UNDEFINED */
    put32le(e + 4, mnote_len);
    put32le(e + 8, mnote_data_off);
    e += 12;

    /* next IFD offset = 0 */
    put32le(e, 0);

    /* Make string */
    memcpy(t + make_data_off, make_str, make_len);

    /* MakerNote body = fuzz payload (owns Canon tag-count + per-entry offsets) */
    if (mnote_len)
        memcpy(t + mnote_data_off, payload, mnote_len);

    /* Drive the public API exactly like the reference harness does. */
    ExifData *image = exif_data_new_from_data(buf, total);
    if (image) {
        /* Force the maker-note data to be materialised / enumerated, the
         * same deeper exercises the reference harness performs. */
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char vbuf[1024];
                exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
            }
        }
        exif_data_fix(image);
        exif_data_unref(image);
    }

    free(buf);
    return 0;
}