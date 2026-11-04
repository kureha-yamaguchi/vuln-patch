#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H8: exif_mnote_data_canon_save  (load-then-save, Canon dialect)
 *
 * Root cause under test: loaders trust an attacker-supplied d->offset that is
 * not consistent with buf_size; after a crafted LOAD the entry format/components
 * and sizes can be inconsistent, and SAVE recomputes
 *   s = exif_format_get_size(format) * components
 * then copies, trusting the loaded sizes/offsets.
 *
 * Route (new vs. the accepted set): build a Canon-identified Exif container in
 * the harness, parse it (interpret_maker_note -> exif_mnote_data_canon_identify
 * -> exif_mnote_data_canon_new -> canon load), THEN drive the save path.  We
 * additionally exercise exif_data_get_byte_order and re-save to force the Canon
 * save loop over the attacker-shaped entries.  The fuzzer owns the maker-note
 * entry offset field (-> d->offset) and the per-entry format/components.
 */

/* Little-endian EXIF/TIFF scaffold builder. */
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;

    /*
     * Carve the controlling fields from the fuzz input (give the fuzzer the
     * full range on each -- no clamping to "safe" values):
     *  - mnote_off  : the data-offset we write into the MakerNote IFD entry;
     *                 this becomes data->priv->offset_mnote -> d->offset,
     *                 the untrusted value every loader trusts.
     *  - mn_count   : number of entries we claim inside the Canon maker note.
     *  - fmt/comps  : first maker-note entry format & components (feed
     *                 exif_format_get_size * components in load AND save).
     */
    uint32_t mnote_off = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                         ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    uint16_t mn_count  = (uint16_t)(data[4] | (data[5] << 8));
    uint16_t fmt       = (uint16_t)(data[6] | (data[7] << 8));

    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    /*
     * Build the container.  Layout (all little-endian / "II"):
     *
     *   "Exif\0\0"                         (6)   EXIF header
     *   TIFF: "II" 0x2a 00  offset(IFD0=8) (8)
     *   IFD0:
     *     count = 1
     *     entry[0]: tag=0x927C (MakerNote), format=7 (UNDEFINED),
     *               components = mnote_len, value-offset = mnote data pos
     *     next-IFD = 0
     *   MakerNote data: Canon-ish IFD so canon_identify may accept it, with
     *     the fuzz-controlled entry offset / format / components spliced in,
     *     followed by the raw fuzz payload for mutation reach.
     *
     * We deliberately let mnote_off (the entry's recorded offset, which drives
     * d->offset) and fmt/comps vary freely.
     */

    /* Construct the maker-note blob. It is itself a tiny TIFF IFD. */
    /* mn: count(2) + count*12 + next(4) + trailing payload */
    size_t mn_entries = (size_t)(mn_count & 0x7);   /* keep the blob small/fast */
    size_t mn_len = 2 + mn_entries * 12 + 4 + payload_len;
    if (mn_len > 0x4000) mn_len = 0x4000;           /* keep per-input work small */

    unsigned char *mn = (unsigned char *)malloc(mn_len);
    if (!mn) return 0;
    memset(mn, 0, mn_len);

    size_t o = 0;
    put16(mn + o, (uint16_t)mn_entries); o += 2;
    for (size_t i = 0; i < mn_entries && o + 12 <= mn_len; ++i) {
        /* tag */
        put16(mn + o + 0, (uint16_t)(0x0001 + i));
        /* format: first entry uses fuzz-chosen format, others UNDEFINED(7) */
        put16(mn + o + 2, (uint16_t)(i == 0 ? fmt : 7));
        /* components: fuzz-derived, full range for the first entry */
        {
            uint32_t comps = (i == 0)
                ? ((uint32_t)mnote_off ^ 0x01010101u)
                : 1u;
            put32(mn + o + 4, comps);
        }
        /* data/value-offset: fuzz-derived offset, drives dofs in loaders */
        put32(mn + o + 8, mnote_off + (uint32_t)(i * 4));
        o += 12;
    }
    /* next-IFD pointer */
    if (o + 4 <= mn_len) { put32(mn + o, 0); o += 4; }
    /* splice raw fuzz payload after the IFD for mutation depth */
    if (payload_len && o < mn_len) {
        size_t n = mn_len - o;
        if (n > payload_len) n = payload_len;
        memcpy(mn + o, payload, n);
    }

    /* Now wrap mn into the outer EXIF/TIFF container. */
    const size_t HEADER = 6;      /* "Exif\0\0" */
    const size_t TIFF   = 8;      /* II 2a 00 + ifd0 offset */
    const size_t IFD0   = 2 + 12 + 4; /* count + 1 entry + next */
    size_t mnote_pos = HEADER + TIFF + IFD0;  /* where mn data starts */
    size_t total = mnote_pos + mn_len;

    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) { free(mn); return 0; }
    memset(buf, 0, total);

    /* EXIF header */
    memcpy(buf, "Exif\0\0", 6);

    /* TIFF header at offset 6; all TIFF offsets are relative to offset 6. */
    unsigned char *tiff = buf + HEADER;
    tiff[0] = 'I'; tiff[1] = 'I';
    put16(tiff + 2, 0x002a);
    put32(tiff + 4, 8);            /* IFD0 starts 8 bytes into TIFF */

    /* IFD0 at tiff+8 */
    unsigned char *ifd0 = tiff + 8;
    put16(ifd0, 1);               /* one entry */
    unsigned char *e0 = ifd0 + 2;
    put16(e0 + 0, 0x927C);        /* EXIF_TAG_MAKER_NOTE */
    put16(e0 + 2, 7);             /* UNDEFINED */
    put32(e0 + 4, (uint32_t)mn_len); /* components = maker-note byte length */
    /* value offset: relative to TIFF start (tiff == buf+6) */
    put32(e0 + 8, (uint32_t)(mnote_pos - HEADER));
    /* next-IFD = 0 */
    put32(ifd0 + 2 + 12, 0);

    /* copy maker-note data into place */
    memcpy(buf + mnote_pos, mn, mn_len);
    free(mn);

    /*
     * Parse: this drives exif_data_load_data -> interpret_maker_note ->
     * exif_mnote_data_canon_identify / exif_mnote_data_canon_new ->
     * canon load, planting attacker-shaped entries with the fuzz-chosen
     * offset/format/components.
     */
    ExifData *ed = exif_data_new_from_data(buf, (unsigned int)total);
    free(buf);
    if (!ed) return 0;

    /* New route touch: byte-order accessor over the parsed data. */
    (void)exif_data_get_byte_order(ed);

    /*
     * Force the SAVE path: exif_data_save_data re-emits every IFD and calls the
     * vendor maker-note save (exif_mnote_data_canon_save), which recomputes
     * s = exif_format_get_size(format) * components and copies entry->data,
     * trusting the sizes established during the crafted load.
     */
    unsigned char *out = NULL;
    unsigned int out_sz = 0;
    exif_data_save_data(ed, &out, &out_sz);
    if (out) free(out);

    /*
     * Second save pass: exercises the save loop again after the first save may
     * have mutated internal state, and re-enters exif_mnote_data_canon_save.
     */
    unsigned char *out2 = NULL;
    unsigned int out2_sz = 0;
    exif_data_save_data(ed, &out2, &out2_sz);
    if (out2) free(out2);

    exif_data_unref(ed);
    return 0;
}