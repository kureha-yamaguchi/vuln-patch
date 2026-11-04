#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Build a minimal Exif/TIFF container whose IFD0 carries a MakerNote tag
 * (0x927C) that begins with a Pentax/Casio identifier ("AOC\0" or "QVC\0").
 * The fuzzer owns the marker, the order bytes, the tag count and the entry
 * offsets inside the MakerNote, so it drives exif_mnote_data_pentax_load
 * through its AOC/QVC/v1 branches and the unchecked exif_get_short() that
 * follows the datao adjustments. */

static void append(unsigned char *buf, unsigned int &pos, const void *src, unsigned int n) {
    memcpy(buf + pos, src, n);
    pos += n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Carve control fields from the fuzz input. */
    if (size < 8) return 0;

    /* byte 0 selects the Pentax/Casio variant marker */
    unsigned int variant = data[0] % 3;      /* 0=AOC II/MM, 1=QVC, 2=v1 (no marker) */
    /* byte 1 selects the MakerNote internal byte order char */
    unsigned char ordchar = (data[1] & 1) ? 'I' : 'M';
    /* bytes 2..3 become the tag-count field read by exif_get_short */
    unsigned char cnt_lo = data[2];
    unsigned char cnt_hi = data[3];
    /* byte 4 controls how much we pad before the marker, shifting datao's
       effective start relative to the computed offsets. */
    unsigned int prepad = data[4] % 8;

    /* The remaining fuzz bytes are spliced into the MakerNote body as raw
       entry/offset material, so mutations vary the per-entry offsets and the
       Casio-v2 / Pentax-v3 branch data. */
    const uint8_t *body = data + 5;
    unsigned int body_len = (unsigned int)(size - 5);
    if (body_len > 400) body_len = 400;

    /* ---- Construct the MakerNote payload ---- */
    unsigned char mnote[512];
    unsigned int mp = 0;

    /* optional padding to let the fuzzer slide datao around */
    for (unsigned int i = 0; i < prepad && mp < sizeof(mnote); ++i)
        mnote[mp++] = body_len ? body[i % body_len] : 0x00;

    if (variant == 0) {
        /* "AOC\0" + order chars -> pentaxV3, order forced by ordchar */
        mnote[mp++] = 'A'; mnote[mp++] = 'O'; mnote[mp++] = 'C'; mnote[mp++] = '\0';
        mnote[mp++] = ordchar; mnote[mp++] = ordchar;  /* II or MM */
    } else if (variant == 1) {
        /* "QVC\0" -> casioV2 */
        mnote[mp++] = 'Q'; mnote[mp++] = 'V'; mnote[mp++] = 'C'; mnote[mp++] = '\0';
        mnote[mp++] = ordchar; mnote[mp++] = ordchar;
    } else {
        /* v1: no marker, parser falls through to pentaxV1 */
        mnote[mp++] = 0x00; mnote[mp++] = 0x1b;
    }

    /* tag count field (read via exif_get_short after datao adjustments) */
    if (mp + 2 <= sizeof(mnote)) {
        mnote[mp++] = cnt_lo;
        mnote[mp++] = cnt_hi;
    }

    /* splice remaining fuzz bytes as the entry table / offset data */
    unsigned int avail = (unsigned int)sizeof(mnote) - mp;
    unsigned int copy = body_len < avail ? body_len : avail;
    if (copy) { memcpy(mnote + mp, body, copy); mp += copy; }

    unsigned int mnote_len = mp;

    /* ---- Build the enclosing Exif/TIFF structure ---- */
    /* Layout:
     *   "Exif\0\0"                         (6)
     *   "II" 0x2a 0x00  IFD0-offset=8      (8)   -> little-endian TIFF
     *   IFD0: count=1
     *     tag 0x927C (MakerNote), type=7 (UNDEFINED), count=mnote_len,
     *         valueoffset -> points past the IFD to the MakerNote bytes
     *   next-IFD = 0
     *   <MakerNote bytes>
     */
    static unsigned char out[1024];
    unsigned int pos = 0;

    const unsigned char exifhdr[6] = {'E','x','i','f',0,0};
    append(out, pos, exifhdr, 6);

    unsigned int tiff_base = pos;           /* "II..." begins here */
    const unsigned char tiffhdr[8] = {'I','I', 0x2a,0x00, 0x08,0x00,0x00,0x00};
    append(out, pos, tiffhdr, 8);

    /* IFD0 begins at tiff_base + 8 */
    unsigned short entry_count = 1;
    out[pos++] = (unsigned char)(entry_count & 0xff);
    out[pos++] = (unsigned char)(entry_count >> 8);

    /* MakerNote value is stored right after:
     *   IFD entry count (2) + one 12-byte entry + next-IFD (4). */
    unsigned int ifd_entry_off = pos;                 (void)ifd_entry_off;
    unsigned int mnote_value_off_in_tiff =
        (pos - tiff_base) + 12 /*this entry*/ + 4 /*next ifd*/;

    /* tag 0x927C */
    out[pos++] = 0x7c; out[pos++] = 0x92;
    /* type = 7 (UNDEFINED) */
    out[pos++] = 0x07; out[pos++] = 0x00;
    /* count = mnote_len */
    out[pos++] = (unsigned char)(mnote_len & 0xff);
    out[pos++] = (unsigned char)((mnote_len >> 8) & 0xff);
    out[pos++] = (unsigned char)((mnote_len >> 16) & 0xff);
    out[pos++] = (unsigned char)((mnote_len >> 24) & 0xff);
    /* value offset (relative to TIFF base) */
    out[pos++] = (unsigned char)(mnote_value_off_in_tiff & 0xff);
    out[pos++] = (unsigned char)((mnote_value_off_in_tiff >> 8) & 0xff);
    out[pos++] = (unsigned char)((mnote_value_off_in_tiff >> 16) & 0xff);
    out[pos++] = (unsigned char)((mnote_value_off_in_tiff >> 24) & 0xff);

    /* next IFD = 0 */
    out[pos++] = 0; out[pos++] = 0; out[pos++] = 0; out[pos++] = 0;

    /* MakerNote bytes */
    if (pos + mnote_len > sizeof(out)) mnote_len = (unsigned int)sizeof(out) - pos;
    memcpy(out + pos, mnote, mnote_len);
    pos += mnote_len;

    unsigned int out_len = pos;

    /* ---- Route 1: drive the constructed container through exif_data_new_from_data,
     *      which reaches interpret_maker_note -> pentax identify/load. ---- */
    ExifData *ed = exif_data_new_from_data(out, out_len);
    if (ed) {
        ExifMnoteData *mn = exif_data_get_mnote_data(ed);
        if (mn) {
            int n = exif_mnote_data_count(mn);

            /* Metamorphic / consistency oracle:
             * exif_mnote_data_count() must agree with the number of indices
             * that exif_mnote_data_get_value() will accept. Any correct
             * implementation returns non-NULL for all indices in [0,n) that
             * it just reported, and the Pentax tag-count cap is 200, so a
             * reported count above that bound means the loader kept entries
             * it should have rejected (symptom of the trust-the-count bug
             * even if the overflow itself was suppressed). */
            if (n < 0 || n > 200) {
                fprintf(stderr,
                    "[oracle:pentax-count] mnote count out of bounds: %d\n", n);
                std::abort();
            }
            for (int i = 0; i < n; ++i) {
                char vbuf[256];
                vbuf[0] = '\0';
                /* This formats each entry; for Pentax SHORT/entry paths it
                 * re-reads entry->data via exif_get_short — exercising the
                 * consumer-side sibling as well. */
                exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
            }
            /* name/title/description reach additional Pentax entry metadata. */
            for (int i = 0; i < n; ++i) {
                exif_mnote_data_get_name(mn, i);
                exif_mnote_data_get_title(mn, i);
                exif_mnote_data_get_description(mn, i);
            }
        }
        exif_data_unref(ed);
    }

    /* ---- Route 2: feed the ORIGINAL fuzz bytes verbatim through the same
     *      API with the reference harness's byte-to-API mapping, so the
     *      recorded PoC seed still drives the library exactly as before and
     *      the MakerNote-offset path remains reachable from mutations. ---- */
    ExifData *raw = exif_data_new_from_data(data, (unsigned int)size);
    if (raw) {
        ExifMnoteData *mn = exif_data_get_mnote_data(raw);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char buf[1024];
                exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
            }
        }
        exif_data_unref(raw);
    }

    return 0;
}