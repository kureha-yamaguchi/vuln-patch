#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Little-endian helpers (we emit an "II" TIFF). */
static void put16(std::vector<uint8_t> &v, size_t off, uint16_t x) {
    v[off + 0] = (uint8_t)(x & 0xff);
    v[off + 1] = (uint8_t)((x >> 8) & 0xff);
}
static void put32(std::vector<uint8_t> &v, size_t off, uint32_t x) {
    v[off + 0] = (uint8_t)(x & 0xff);
    v[off + 1] = (uint8_t)((x >> 8) & 0xff);
    v[off + 2] = (uint8_t)((x >> 16) & 0xff);
    v[off + 3] = (uint8_t)((x >> 24) & 0xff);
}

/*
 * Build an EXIF blob whose IFD0 holds a single MakerNote (tag 0x927c) entry.
 * The MakerNote payload begins with "AOC\0" or "QVC\0" so that
 * exif_mnote_data_pentax_identify selects the Pentax/Casio loader.
 *
 * Crucially: the MakerNote entry's *data offset* field (which becomes
 * data->priv->offset_mnote -> n->offset in the pentax loader) is taken
 * directly from the fuzzer and left unclamped, so the loader sees an
 * offset that may be inconsistent with buf_size.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    /* Carve control fields from the front of the fuzz input. */
    if (size < 12) {
        /* Still feed raw bytes so the recorded PoC (reference-harness
         * mapping) continues to reach the same code path unchanged. */
        ExifData *raw = exif_data_new_from_data(data, (unsigned int)size);
        if (raw) {
            exif_data_get_mnote_data(raw);
            exif_data_fix(raw);
            exif_data_unref(raw);
        }
        return 0;
    }

    /* Fuzzer-controlled fields. */
    uint32_t ctrl_offset = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                           ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    uint8_t  variant_sel = data[4];       /* selects AOC vs QVC vs v1 */
    uint8_t  order_a     = data[5];       /* pentax inner order byte 1 */
    uint8_t  order_b     = data[6];       /* pentax inner order byte 2 */
    uint16_t tcount      = (uint16_t)(data[7] | (data[8] << 8)); /* tag count */
    uint8_t  entry0_lo   = data[9];
    uint8_t  entry0_hi   = data[10];
    uint8_t  pad         = data[11];
    (void)pad;

    /* The remainder becomes the MakerNote inner payload (after the
     * 4-byte signature + 2 order bytes + 2-byte count). */
    const uint8_t *payload = data + 12;
    size_t payload_len = size - 12;

    /* ---- Assemble the MakerNote blob ---- */
    std::vector<uint8_t> mnote;
    /* Signature */
    if ((variant_sel & 3) == 0) {
        mnote.push_back('A'); mnote.push_back('O'); mnote.push_back('C'); mnote.push_back('\0');
        mnote.push_back(order_a); mnote.push_back(order_b);   /* II/MM or casio v2 */
    } else if ((variant_sel & 3) == 1) {
        mnote.push_back('Q'); mnote.push_back('V'); mnote.push_back('C'); mnote.push_back('\0');
        mnote.push_back(order_a); mnote.push_back(order_b);
    } else {
        /* v1 branch: no "AOC"/"QVC" prefix, still Pentax-identified. */
        mnote.push_back(0x00); mnote.push_back(0x1b);
        mnote.push_back(order_a); mnote.push_back(order_b);
    }
    /* Tag count short (fuzzer controlled; loader caps at >200). */
    mnote.push_back((uint8_t)(tcount & 0xff));
    mnote.push_back((uint8_t)((tcount >> 8) & 0xff));
    /* Entry words from fuzzer, then overflow with payload. */
    mnote.push_back(entry0_lo);
    mnote.push_back(entry0_hi);
    for (size_t i = 0; i < payload_len && mnote.size() < 65000; ++i) {
        mnote.push_back(payload[i]);
    }

    const uint16_t mnote_len = (uint16_t)mnote.size();

    /* ---- Assemble the EXIF/TIFF container (little-endian) ----
     *
     * Layout:
     *   [0..5]   "Exif\0\0"            (ExifHeader)
     *   [6..7]   "II"                  (TIFF byte order)
     *   [8..9]   0x002a
     *   [10..13] IFD0 offset = 8       (relative to TIFF start at byte 6)
     *   [14..]   IFD0:
     *            count = 1
     *            entry: tag=0x927c(MakerNote) fmt=UNDEFINED(7) comps=mnote_len
     *                   value-offset = ctrl_offset  (<-- attacker field)
     *            next-IFD = 0
     *   [..]     MakerNote bytes
     */
    const size_t tiff_base = 6;             /* TIFF data starts here */
    const size_t ifd_rel   = 8;             /* IFD0 at TIFF+8 */
    const size_t ifd_abs   = tiff_base + ifd_rel;  /* = 14 */
    const size_t ifd_size  = 2 + 12 + 4;    /* count + 1 entry + next */
    const size_t mnote_abs = ifd_abs + ifd_size;

    std::vector<uint8_t> buf(mnote_abs + mnote.size(), 0);

    /* EXIF header */
    memcpy(&buf[0], "Exif\0\0", 6);
    /* TIFF header */
    buf[6] = 'I'; buf[7] = 'I';
    put16(buf, 8, 0x002a);
    put32(buf, 10, (uint32_t)ifd_rel);

    /* IFD0 */
    put16(buf, ifd_abs + 0, 1);                 /* 1 entry */
    put16(buf, ifd_abs + 2, 0x927c);            /* EXIF_TAG_MAKER_NOTE */
    put16(buf, ifd_abs + 4, 7);                 /* format = UNDEFINED */
    put32(buf, ifd_abs + 6, (uint32_t)mnote_len); /* components */
    /*
     * Value offset. The MakerNote data physically lives at (mnote_abs - 6)
     * relative to the TIFF base, which is what a correct file would store.
     * But we deliberately let the fuzzer override it with ctrl_offset so the
     * loader's n->offset is inconsistent with buf_size. Mix: half the time
     * use the real offset so a baseline-valid Pentax note is parsed, half
     * the time use the raw attacker value.
     */
    {
        uint32_t real_off = (uint32_t)(mnote_abs - tiff_base);
        uint32_t use_off = (variant_sel & 0x80) ? ctrl_offset : real_off;
        put32(buf, ifd_abs + 8, use_off);
    }
    put32(buf, ifd_abs + 14, 0);                /* next IFD = 0 */

    /* MakerNote bytes */
    memcpy(&buf[mnote_abs], mnote.data(), mnote.size());

    /* ---- Drive the real public API into the Pentax loader ---- */
    ExifData *image = exif_data_new_from_data(buf.data(), (unsigned int)buf.size());
    if (image) {
        /* Force maker-note interpretation and value extraction, which
         * walks the entries the pentax loader produced. */
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char vb[256];
                exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
            }
        }
        unsigned char *out = nullptr;
        unsigned int outsz = 0;
        exif_data_save_data(image, &out, &outsz);
        free(out);
        exif_data_fix(image);
        exif_data_unref(image);
    }

    /* ---- Also feed the raw bytes exactly like the reference harness,
     * so the recorded PoC still reaches the original code path. ---- */
    ExifData *raw = exif_data_new_from_data(data, (unsigned int)size);
    if (raw) {
        exif_data_get_mnote_data(raw);
        exif_data_fix(raw);
        exif_data_unref(raw);
    }

    return 0;
}