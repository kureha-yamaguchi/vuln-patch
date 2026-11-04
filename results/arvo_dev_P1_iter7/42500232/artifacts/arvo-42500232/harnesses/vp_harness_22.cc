#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstring>
#include <vector>

/*
 * H4: mnote_canon_entry_count_values sibling.
 *
 * Build an EXIF container whose MakerNote is accepted by the Canon
 * identifier, then drive the Canon value-interpretation path after load.
 * mnote_canon_entry_count_values() reads exif_get_short(entry->data) and
 * computes MIN(entry->size - 2, val)/2 for SETTINGS_1/SETTINGS_2/
 * CUSTOM_FUNCS/COLOR_INFORMATION tags of format SHORT, assuming
 * entry->data has >= 2 bytes and entry->size >= 2.  We let the fuzzer own
 * the MakerNote body bytes (tag ids, formats, counts, sizes) so that a
 * load which leaves an entry with size<2 or a short/undersized data
 * buffer causes the parallel over-read / unsigned underflow.
 *
 * Canon is identified (exif_mnote_data_canon_identify) primarily by the
 * camera Make being "Canon", so we emit a real Make tag plus a MakerNote
 * tag in IFD0 and splice fuzzer bytes into the MakerNote body.
 */

/* little-endian helpers */
static void put16(std::vector<unsigned char> &v, size_t off, uint16_t x) {
    v[off]   = (unsigned char)(x & 0xff);
    v[off+1] = (unsigned char)((x >> 8) & 0xff);
}
static void put32(std::vector<unsigned char> &v, size_t off, uint32_t x) {
    v[off]   = (unsigned char)(x & 0xff);
    v[off+1] = (unsigned char)((x >> 8) & 0xff);
    v[off+2] = (unsigned char)((x >> 16) & 0xff);
    v[off+3] = (unsigned char)((x >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* The fuzzer owns the MakerNote body; need a little to be useful. */
    if (size < 4) return 0;

    /*
     * Layout we build (all intel / little-endian):
     *
     *   "Exif\0\0"                               (6)
     *   TIFF header: "II" 0x2a offset=8          (8)
     *   IFD0:
     *     count = 2                              (2)
     *     entry[0]: Make tag (0x010f) ASCII      (12)
     *     entry[1]: MakerNote tag (0x927c) UNDEF (12)
     *     next IFD = 0                           (4)
     *   Make string "Canon\0"                    (6)
     *   MakerNote body = fuzzer bytes
     *
     * The MakerNote body is passed verbatim to the Canon loader after
     * identify() succeeds (Make == "Canon").  Its internal structure
     * (IFD-style: count + 12-byte entries) is carved by the fuzzer from
     * (data, size), so tag ids / formats / component counts / value
     * offsets that produce short entry->data and size<2 are reachable.
     */

    const char *make = "Canon\0";   /* 6 bytes incl NUL */
    const size_t make_len = 6;

    const size_t exif_hdr = 6;
    const size_t tiff_off = exif_hdr;        /* TIFF header starts here */
    const size_t ifd0_off = tiff_off + 8;    /* IFD0 at offset 8 from TIFF */

    const size_t ifd0_count = 2;
    const size_t ifd0_bytes = 2 + ifd0_count * 12 + 4;

    const size_t make_data_off = ifd0_off + ifd0_bytes;        /* abs file */
    const size_t mnote_data_off = make_data_off + make_len;     /* abs file */

    /* TIFF-relative offsets (from start of TIFF header = tiff_off) */
    const size_t make_data_tiff = make_data_off - tiff_off;
    const size_t mnote_data_tiff = mnote_data_off - tiff_off;

    const size_t total = mnote_data_off + size;

    std::vector<unsigned char> buf(total, 0);

    /* EXIF header */
    memcpy(&buf[0], "Exif\0\0", 6);

    /* TIFF header: II, magic 0x2a, IFD0 offset = 8 */
    buf[tiff_off + 0] = 'I';
    buf[tiff_off + 1] = 'I';
    put16(buf, tiff_off + 2, 0x002a);
    put32(buf, tiff_off + 4, 8);

    /* IFD0 */
    put16(buf, ifd0_off, (uint16_t)ifd0_count);

    size_t e = ifd0_off + 2;
    /* entry[0]: Make (0x010f), ASCII (format 2), count = make_len */
    put16(buf, e + 0, 0x010f);
    put16(buf, e + 2, 2);                 /* ASCII */
    put32(buf, e + 4, (uint32_t)make_len);
    put32(buf, e + 8, (uint32_t)make_data_tiff);
    e += 12;

    /* entry[1]: MakerNote (0x927c), UNDEFINED (format 7), count = size */
    put16(buf, e + 0, 0x927c);
    put16(buf, e + 2, 7);                 /* UNDEFINED */
    put32(buf, e + 4, (uint32_t)size);
    put32(buf, e + 8, (uint32_t)mnote_data_tiff);
    e += 12;

    /* next IFD offset = 0 */
    put32(buf, e, 0);

    /* Make string */
    memcpy(&buf[make_data_off], make, make_len);

    /* MakerNote body = raw fuzzer bytes (fuzzer owns Canon entry fields) */
    memcpy(&buf[mnote_data_off], data, size);

    /* Parse — this reaches interpret_maker_note -> Canon identify/load. */
    ExifData *ed = exif_data_new_from_data(buf.data(), (unsigned int)buf.size());
    if (!ed)
        return 0;

    /*
     * NEW ROUTE: drive the Canon value-interpretation path.
     *
     * exif_mnote_data_get_name / get_title / get_description and
     * get_value route through the Canon mnote vtable, which calls
     * mnote_canon_entry_count_values() (and mnote_canon_entry_get_value)
     * on each loaded entry.  Those are the sibling callers of
     * exif_get_short(entry->data) with MIN(entry->size - 2, val).
     *
     * We call get_name/get_title/get_description (not exercised by the
     * accepted harnesses' get_value-only dump) FIRST, before any call
     * that would re-trigger the known Apple crash, so on the fixed build
     * this whole route runs.
     */
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            /* count_values is invoked internally while formatting values;
               get_name/title/description + get_value all traverse it. */
            const char *nm = exif_mnote_data_get_name(mn, i);
            (void)nm;
            const char *tt = exif_mnote_data_get_title(mn, i);
            (void)tt;
            const char *ds = exif_mnote_data_get_description(mn, i);
            (void)ds;

            char vbuf[256];
            exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
        }
    }

    exif_data_unref(ed);
    return 0;
}