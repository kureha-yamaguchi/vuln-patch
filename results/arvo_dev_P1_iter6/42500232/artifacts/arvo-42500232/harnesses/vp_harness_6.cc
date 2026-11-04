#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H5: exif_mnote_data_pentax_load sibling route.
 *
 * Root cause: vendor MakerNote loaders trust file-controlled count/offset
 * fields and index past the buffer. The Pentax loader computes
 * datao = 6 + n->offset, does CHECKOVERFLOW(datao, buf_size, 8), then on the
 * AOC/QVC branch bumps datao += 6 and reads exif_get_short(buf + datao) for
 * the tag count and parses per-entry offsets afterwards — the extra bumps and
 * per-entry offsets are not re-validated against buf_size.
 *
 * This harness builds a conformant Exif/TIFF container with IFD0 carrying a
 * MakerNote tag (0x927C) whose bytes begin with the Pentax/Casio "AOC\0" or
 * "QVC\0" marker so interpret_maker_note dispatches to the Pentax loader.
 * The fuzzer owns the marker, byte-order bytes, count and entry offsets inside
 * the MakerNote payload, and also the MakerNote tag's value-offset placement
 * within the IFD (which becomes n->offset).
 *
 * We take the DIRECT in-memory route via exif_loader_write / exif_loader_get_data
 * (not exif_data_new_from_data) so this harness opens a different public
 * entry point into exif_data_load_data than the accepted set's apple path.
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
    /* Need a few control bytes plus a MakerNote payload to splice. */
    if (size < 8)
        return 0;

    /* Carve control fields from the head; rest is the raw MakerNote payload. */
    const uint8_t marker_sel = data[0];          /* AOC vs QVC vs v1 */
    const uint8_t order_sel  = data[1];          /* II vs MM inside AOC */
    /* MakerNote tag's value offset relative to TIFF start -> becomes n->offset.
       Fuzzer fully owns the low bits; do NOT clamp to a "safe" value. */
    const uint32_t mn_value_offset_lo = data[2]; /* raw low byte */

    const uint8_t *payload = data + 3;
    size_t payload_len = size - 3;

    /* Cap the MakerNote payload so total stays bounded and the fuzzer is fast. */
    if (payload_len > 4096)
        payload_len = 4096;

    /*
     * Layout we emit (all little-endian / "II"):
     *
     *   [0..5]   "Exif\0\0"  (ExifHeader)
     *   TIFF start at offset 6:
     *   [6..7]   "II"
     *   [8..9]   0x002a
     *   [10..13] IFD0 offset = 8  (relative to TIFF start)
     *   IFD0 at TIFF+8:
     *     count = 1
     *     entry 0: tag=0x927C (MakerNote), format=7 (UNDEFINED),
     *              components=payload_len, value_offset = mn_data_off
     *     next IFD = 0
     *   MakerNote bytes at TIFF+mn_data_off: our crafted Pentax payload
     */

    /* Space before the MakerNote payload: header(6)+TIFF-header(8)+IFD(2+12+4). */
    const unsigned int tiff_base = 6;                 /* "Exif\0\0" */
    const unsigned int ifd0_rel  = 8;                 /* IFD0 at TIFF+8 */
    const unsigned int ifd0_abs  = tiff_base + ifd0_rel;
    const unsigned int ifd0_bytes = 2 + 12 + 4;       /* count + 1 entry + next */
    /* MakerNote value data placed right after IFD0. */
    const unsigned int mn_abs = ifd0_abs + ifd0_bytes;
    const unsigned int mn_rel = mn_abs - tiff_base;   /* offset relative to TIFF */

    /*
     * We want the library-computed offset_mnote (n->offset) to be driven by the
     * fuzzer. The MakerNote entry's value-offset field (relative to TIFF start)
     * is what libexif records; the loader then receives d/ds covering the whole
     * data and offset = offset_mnote. We set the entry value-offset to mn_rel
     * so the data is actually found, but we XOR in a fuzzer-controlled low byte
     * so the recorded offset can be nudged off the real data start, exercising
     * the "datao = 6 + n->offset" unvalidated-path assumption.
     *
     * To keep the MakerNote discoverable yet let the fuzzer perturb the offset,
     * base on mn_rel and allow a small signed-ish nudge from the fuzz byte.
     */
    unsigned int entry_value_off = mn_rel;
    /* Let the fuzzer push the recorded offset around (owns the controlling field). */
    entry_value_off ^= (mn_value_offset_lo & 0x0f);

    const size_t total = (size_t)mn_abs + payload_len;
    if (total > 70000)
        return 0;

    unsigned char *blob = (unsigned char *)malloc(total);
    if (!blob)
        return 0;
    memset(blob, 0, total);

    /* Exif header */
    memcpy(blob, "Exif\0\0", 6);

    /* TIFF header (Intel) */
    memcpy(blob + tiff_base, "II", 2);
    put16le(blob + tiff_base + 2, 0x002a);
    put32le(blob + tiff_base + 4, ifd0_rel);

    /* IFD0 */
    unsigned char *ifd = blob + ifd0_abs;
    put16le(ifd, 1);                                  /* 1 entry */
    unsigned char *e = ifd + 2;
    put16le(e + 0, 0x927C);                           /* MakerNote tag */
    put16le(e + 2, 7);                                /* format UNDEFINED */
    put32le(e + 4, (uint32_t)payload_len);            /* components == byte count */
    put32le(e + 8, entry_value_off);                  /* value offset (-> n->offset) */
    put32le(ifd + 2 + 12, 0);                         /* next IFD = 0 */

    /*
     * Craft the Pentax/Casio MakerNote payload at mn_abs.
     * exif_mnote_data_pentax_load reads buf+datao where datao = 6 + n->offset.
     * Here buf == d (the TIFF-stripped Exif data starting at "Exif\0\0"? no:
     * interpret_maker_note passes d = pointer to data at offset 6 region).
     *
     * In practice the loader is handed (d, ds) covering from the TIFF start,
     * and offset = offset_mnote. The marker detection memcmp(buf+datao, "AOC"...)
     * therefore lands inside our payload region when offsets line up; the fuzzer
     * owns the marker and byte-order bytes so it can hit AOC/QVC/v1 branches.
     *
     * We write the fuzzer's raw payload first, then overlay a chosen marker at
     * the payload start so the branch is reachable, while leaving the count and
     * entry bytes under fuzzer control.
     */
    if (payload_len >= 1)
        memcpy(blob + mn_abs, payload, payload_len);

    /* Overlay a marker chosen by the fuzzer to steer the Pentax variant branch. */
    if (payload_len >= 6) {
        unsigned char *mn = blob + mn_abs;
        switch (marker_sel % 3) {
            case 0: /* AOC with II/MM selectable -> pentaxV3 / casio v2 */
                memcpy(mn, "AOC\0", 4);
                if ((order_sel & 1) == 0) { mn[4] = 'I'; mn[5] = 'I'; }
                else                      { mn[4] = 'M'; mn[5] = 'M'; }
                break;
            case 1: /* QVC -> Casio v2 */
                memcpy(mn, "QVC\0", 4);
                /* bytes 4,5 left as fuzz data */
                break;
            case 2:
                /* leave fuzzer bytes: hits Pentax v1 unless they match AOC/QVC */
                break;
        }
    }

    /* ---- Route in via the loader (distinct public entry point) ---- */
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        exif_loader_write(loader, blob, (unsigned int)total);
        ExifData *ed = exif_loader_get_data(loader);
        if (ed) {
            /* Force the MakerNote into the value-extraction consumer paths too. */
            ExifMnoteData *mn = exif_data_get_mnote_data(ed);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                if (num < 0) num = 0;
                if (num > 4096) num = 4096;
                for (int i = 0; i < num; ++i) {
                    char vbuf[256];
                    exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                }
            }
            exif_data_unref(ed);
        }
        exif_loader_unref(loader);
    }

    free(blob);
    return 0;
}