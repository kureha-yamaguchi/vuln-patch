#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H4: mnote_canon_entry_count_values
 *
 * Route: build a TIFF/EXIF container in-memory that carries a Canon MakerNote
 * (so exif_mnote_data_canon_identify accepts it and interpret_maker_note picks
 * the Canon loader). After exif_data_new_from_data parses it, drive the
 * post-load value-interpretation path (exif_mnote_data_get_value ->
 * mnote_canon_entry_count_values / mnote_canon_entry_get_value), which calls
 * exif_get_short(entry->data) and does MIN(entry->size - 2, val) arithmetic.
 *
 * The fuzzer owns the MakerNote entry bytes (tag/format/components/offset and
 * the referenced data) so a SETTINGS_1/COLOR_INFORMATION SHORT entry with a
 * short/zero-length data buffer exercises the size-2 underflow / over-read in
 * the Canon value path, a sibling of the Apple over-read.
 *
 * All the heavy lifting is done by the real public API; the harness only
 * assembles a well-formed-enough container and splices fuzz bytes into the
 * MakerNote.
 */

static void put16le(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32le(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /*
     * Carve a Canon MakerNote body from the fuzz bytes. The remainder of the
     * fuzz input becomes the MakerNote payload area, letting libFuzzer control
     * every per-entry field (tag/format/components/offset) and the data the
     * Canon value getters read back.
     */
    if (size < 4)
        return 0;

    /* Controlled fields carved explicitly, given the full value range. */
    uint16_t entry_tag    = (uint16_t)(data[0] | (data[1] << 8));
    uint16_t entry_format = (uint16_t)(data[2] | (data[3] << 8));

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;
    if (payload_len > 4096)
        payload_len = 4096;

    /*
     * Canon MakerNote body layout (Intel byte order, no leading signature —
     * Canon notes begin directly with the IFD entry count at offset 0):
     *
     *   [0..1]   entry count (we emit exactly 1)
     *   [2..13]  one 12-byte IFD entry:
     *              [2..3]  tag
     *              [4..5]  format
     *              [6..9]  components
     *              [10..13] value/offset
     *   [14..17] next-IFD offset (4 bytes) -> 0
     *   [18..]   data area referenced by entry value-offset
     *
     * The MakerNote offset within the EXIF/TIFF stream is the start of this
     * body; Canon offsets referenced by the entry are relative to the TIFF
     * header base, which the loader accounts for via its stored offset.
     */
    const unsigned int MN_HEADER = 2 + 12 + 4;          /* count + 1 entry + next-ifd */
    unsigned int mn_body_len = MN_HEADER + (unsigned int)payload_len;

    unsigned char *mn = (unsigned char *)malloc(mn_body_len);
    if (!mn)
        return 0;
    memset(mn, 0, mn_body_len);

    /* entry count = 1 */
    put16le(mn + 0, 1);

    /* entry */
    put16le(mn + 2, entry_tag);
    put16le(mn + 4, entry_format);

    /* components: derive from payload length so SHORT entries look plausible */
    uint32_t comps = (uint32_t)(payload_len / 2);
    if (comps == 0) comps = 1;
    put32le(mn + 6, comps);

    /* value/offset field: if value fits in 4 bytes it is inline, else an
       offset into the data area. We let it point at the data area that we
       append after the next-IFD field. The loader resolves this relative to
       the MakerNote base. */
    /* data area begins right after next-IFD field within the MakerNote body */
    put32le(mn + 10, MN_HEADER);

    /* next-IFD offset at offset 14 (immediately after the 12-byte entry) */
    put32le(mn + 14, 0);

    /* copy fuzz payload into the data area at offset 18 */
    if (payload_len)
        memcpy(mn + MN_HEADER, payload, payload_len);

    /*
     * Now wrap this MakerNote body in a minimal TIFF/EXIF structure:
     *
     *   "Exif\0\0"                 (6 bytes EXIF header)
     *   TIFF header "II*\0"        + IFD0 offset (8)
     *   IFD0: 1 entry -> MakerNote tag (0x927c), UNDEFINED, count=mn_body_len,
     *         value-offset -> where the MakerNote body sits
     *   next-IFD = 0
     *   <MakerNote body>
     *
     * All offsets inside TIFF are relative to the start of the TIFF header
     * (i.e. just after the 6-byte "Exif\0\0").
     */
    const unsigned int EXIF_HDR = 6;    /* "Exif\0\0" */
    const unsigned int TIFF_HDR = 8;    /* II*\0 + ifd0 offset */
    const unsigned int IFD0_OFF = TIFF_HDR;          /* IFD0 right after TIFF header */
    const unsigned int IFD0_SIZE = 2 + 12 + 4;       /* count + 1 entry + next */
    const unsigned int MN_OFF = IFD0_OFF + IFD0_SIZE; /* MakerNote body location */

    unsigned int total = EXIF_HDR + MN_OFF + mn_body_len;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) {
        free(mn);
        return 0;
    }
    memset(buf, 0, total);

    unsigned char *tiff = buf + EXIF_HDR;

    /* EXIF header */
    memcpy(buf, "Exif\0\0", 6);

    /* TIFF header: Intel */
    tiff[0] = 'I';
    tiff[1] = 'I';
    put16le(tiff + 2, 0x002a);
    put32le(tiff + 4, IFD0_OFF);

    /* IFD0 */
    unsigned char *ifd0 = tiff + IFD0_OFF;
    put16le(ifd0 + 0, 1);                    /* one entry */
    /* MakerNote tag */
    put16le(ifd0 + 2, 0x927c);               /* EXIF_TAG_MAKER_NOTE */
    put16le(ifd0 + 4, 7);                    /* EXIF_FORMAT_UNDEFINED */
    put32le(ifd0 + 6, mn_body_len);          /* components (byte count) */
    put32le(ifd0 + 10, MN_OFF);              /* value offset -> MakerNote body */
    put32le(ifd0 + 14, 0);                   /* next IFD */

    /* MakerNote body */
    memcpy(tiff + MN_OFF, mn, mn_body_len);

    free(mn);

    /* Parse through the real public API; this drives interpret_maker_note and
       the Canon MakerNote loader. */
    ExifData *ed = exif_data_new_from_data(buf, total);
    free(buf);

    if (ed) {
        /* Post-load value-interpretation path: this is the route into
           mnote_canon_entry_count_values / mnote_canon_entry_get_value, which
           call exif_get_short(entry->data) and do entry->size-2 arithmetic. */
        ExifMnoteData *mn_md = exif_data_get_mnote_data(ed);
        if (mn_md) {
            int num = exif_mnote_data_count(mn_md);
            for (int i = 0; i < num; ++i) {
                char vbuf[1024];
                exif_mnote_data_get_value(mn_md, i, vbuf, sizeof(vbuf));
            }
        }
        exif_data_unref(ed);
    }

    return 0;
}