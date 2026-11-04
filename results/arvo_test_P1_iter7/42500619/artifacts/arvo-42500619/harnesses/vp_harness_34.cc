#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H4: exif_mnote_data_canon_load
 *
 * Route: build a Canon-identified EXIF/TIFF container IN THE HARNESS so that
 * interpret_maker_note dispatches to the Canon loader (exif_mnote_data_canon_load),
 * rather than the Apple loader that the recorded PoC hits. The fuzzer owns the
 * MakerNote entry's data offset (which becomes n->offset, i.e. datao = 6+n->offset),
 * the tag count short, and the per-entry 12-byte records. These are the controlling
 * fields the stated root cause names: an attacker-chosen offset combined with
 * buf_size is only guarded by CHECKOVERFLOW(datao,buf_size,2) before reading the
 * tag count and looping over entries.
 *
 * We assemble a minimal but well-formed TIFF structure:
 *   "Exif\0\0" header
 *   "II" little-endian, 0x002a, IFD0 offset = 8
 *   IFD0 with 2 entries:
 *     - Make tag (0x010f) = "Canon\0" (Canon identify is heuristic on Make)
 *     - MakerNote tag (0x927c) pointing at a MakerNote blob
 *   The MakerNote blob's internal layout (tag count + records) is spliced from
 *   the fuzz bytes so libFuzzer drives datao / tag count / records freely.
 *
 * We do NOT clamp the controlling fields; they come straight from the fuzz input.
 * The container framing (magic/version/IFD skeleton) is fixed so the fuzzer starts
 * already inside the Canon dialect.
 *
 * We then additionally exercise the mnote API (exif_data_get_mnote_data,
 * exif_mnote_data_count, exif_mnote_data_get_value) to drive the loaded (possibly
 * inconsistent) Canon entries, and save/fix to exercise parallel save paths.
 */

static inline void put16le(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static inline void put32le(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need a few control bytes plus some MakerNote payload. */
    if (size < 8) return 0;

    /* Carve controlling fields from the head of the fuzz input. */
    /* makernote_rel_off: offset of the MakerNote blob inside the TIFF body
       relative to just after the Exif header (the "6" base inside loaders).
       We let the fuzzer choose this freely; it directly feeds n->offset. */
    uint32_t mn_rel_off = (uint32_t)data[0] | ((uint32_t)data[1] << 8);

    /* The fuzzer-controlled portion that will become the MakerNote blob:
       tag-count short + per-entry 12-byte records, plus any trailing data. */
    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    /* Keep payload bounded so each execution is cheap/fast. */
    if (payload_len > 4096) payload_len = 4096;

    /* ---- Build the TIFF/EXIF container ---- */
    /*
     * Layout (offsets relative to TIFF base, which is after "Exif\0\0"):
     *   0  : "II" , 0x002a , IFD0offset(=8)       (8 bytes)
     *   8  : IFD0 : count=2 (2)                    (2 bytes)
     *   10 : entry Make (12)                       -> value offset = makebuf
     *   22 : entry MakerNote (12)                  -> value offset = mnbuf
     *   34 : next-IFD offset = 0 (4)               (4 bytes)
     *   38 : "Canon\0" (Make value, 6 bytes, pad to 8) 
     *   46 : MakerNote blob (payload_len bytes)
     */
    const char makeStr[] = "Canon";          /* 6 bytes incl NUL */
    const uint32_t makeValLen = 6;

    const size_t HDR = 6;                     /* "Exif\0\0" */
    const size_t tiff_ifd0 = 8;
    const size_t ifd_count = 2;
    const size_t ifd_entries_off = tiff_ifd0 + 2;      /* = 10 */
    const size_t ifd_next_off = ifd_entries_off + ifd_count * 12; /* = 34 */
    const size_t make_val_off = ifd_next_off + 4;      /* = 38 */
    const size_t mn_val_off = make_val_off + 8;        /* = 46 (pad make to 8) */

    size_t tiff_len = mn_val_off + payload_len;
    size_t total = HDR + tiff_len;

    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return 0;
    memset(buf, 0, total);

    /* Exif header */
    memcpy(buf, "Exif\0\0", 6);

    unsigned char *tiff = buf + HDR;

    /* TIFF header: little-endian */
    tiff[0] = 'I'; tiff[1] = 'I';
    put16le(tiff + 2, 0x002a);
    put32le(tiff + 4, (uint32_t)tiff_ifd0);

    /* IFD0 */
    put16le(tiff + tiff_ifd0, (uint16_t)ifd_count);

    /* Entry 0: Make (tag 0x010f, format ASCII=2, count=makeValLen) */
    unsigned char *e0 = tiff + ifd_entries_off;
    put16le(e0 + 0, 0x010f);               /* tag Make */
    put16le(e0 + 2, 2);                     /* ASCII */
    put32le(e0 + 4, makeValLen);           /* components */
    put32le(e0 + 8, (uint32_t)make_val_off); /* value offset */

    /* Entry 1: MakerNote (tag 0x927c, format UNDEFINED=7, count=payload_len) */
    unsigned char *e1 = tiff + ifd_entries_off + 12;
    put16le(e1 + 0, 0x927c);               /* tag MakerNote */
    put16le(e1 + 2, 7);                     /* UNDEFINED */
    put32le(e1 + 4, (uint32_t)payload_len);/* components */
    /*
     * The MakerNote entry's value offset becomes data->priv->offset_mnote,
     * which is forwarded to exif_mnote_data_set_offset -> n->offset. The Canon
     * loader then computes datao = 6 + n->offset. We point this at the real
     * blob location BUT let the fuzzer perturb it via mn_rel_off so it can
     * drive datao past the buffer / near the CHECKOVERFLOW edge.
     *
     * Base (correct) location is mn_val_off; we add the fuzzer-chosen delta.
     * Do NOT clamp -- give the full 16-bit range so the offset can wrap or
     * overrun relative to buf_size.
     */
    uint32_t mn_value_offset = (uint32_t)mn_val_off + mn_rel_off;
    put32le(e1 + 8, mn_value_offset);

    /* next-IFD offset = 0 already (memset). */

    /* Make value */
    memcpy(tiff + make_val_off, makeStr, makeValLen);

    /* MakerNote blob: fuzzer-owned tag count short + 12-byte records. */
    if (payload_len) memcpy(tiff + mn_val_off, payload, payload_len);

    /* ---- Drive the real public API ---- */
    ExifData *ed = exif_data_new_from_data(buf, (unsigned int)total);

    if (ed) {
        /* Exercise the loaded (possibly Canon) MakerNote entries. */
        ExifMnoteData *mn = exif_data_get_mnote_data(ed);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char vb[256];
                exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
            }
        }

        /* Exercise the parallel save path (H8-adjacent: trusts loaded sizes). */
        unsigned char *outbuf = NULL;
        unsigned int outsz = 0;
        exif_data_save_data(ed, &outbuf, &outsz);
        if (outbuf) free(outbuf);

        exif_data_fix(ed);
        exif_data_unref(ed);
    }

    free(buf);
    return 0;
}