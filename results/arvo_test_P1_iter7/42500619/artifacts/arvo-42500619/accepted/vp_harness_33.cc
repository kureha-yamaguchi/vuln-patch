#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H3: exif_mnote_data_olympus_load
 *
 * Route: exif_data_new_from_data() -> exif_data_load_data() ->
 *        interpret_maker_note() -> exif_mnote_data_olympus_identify() ->
 *        exif_mnote_data_olympus_new() -> exif_mnote_data_load() ->
 *        exif_mnote_data_olympus_load().
 *
 * Root cause (shared with the Apple loader): the vendor loader computes
 * o2 = 6 + n->offset where n->offset is a separately-supplied attacker
 * value coming from the MakerNote IFD entry's data offset, then guards
 * only o2 vs buf_size with CHECKOVERFLOW(o2,buf_size,10) before indexing
 * buf[o2+6], buf[o2+6+1] and reading shorts, trusting the offset to be
 * consistent with buf_size.
 *
 * This harness builds an Exif/TIFF/IFD0 container in memory with a
 * MakerNote tag whose payload begins with an Olympus/Sanyo/Epson/Nikon
 * signature so interpret_maker_note picks the Olympus loader, and lets
 * the fuzzer own:
 *   - the MakerNote IFD entry's data offset (-> n->offset, uncapped),
 *   - the vendor signature selector,
 *   - the version/order bytes and entry count inside the payload.
 *
 * The fixed PoC mapping of the reference harness is preserved as a
 * fallback: if the carved header is not present we feed (data,size)
 * straight to exif_data_new_from_data(), so the recorded Apple PoC still
 * drives the anchored path.
 */

static void mnote_dump(ExifData *data) {
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char buf[1024];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        }
    }
}

static void dump_value(ExifEntry *entry, void *user_data) {
    char buf[1024];
    exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
    exif_content_foreach_entry(content, dump_value, NULL);
}

static void data_dump(ExifData *data) {
    exif_data_foreach_content(data, data_func, NULL);
}

static void run_generic(const uint8_t *data, size_t size) {
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
        exif_data_get_mnote_data(image);
        data_dump(image);
        mnote_dump(image);
        unsigned char *buf = NULL;
        unsigned int sz = 0;
        exif_data_save_data(image, &buf, &sz);
        free(buf);
        exif_data_fix(image);
        exif_data_unref(image);
    }
}

/* little-endian helpers */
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
    /*
     * Carve control bytes:
     *   data[0]      -> vendor selector
     *   data[1..4]   -> mnote entry data offset (LE, attacker's n->offset source)
     *   data[5..6]   -> entry count written into payload (LE)
     *   data[7]      -> version/order selector byte
     *   data[8..]    -> remaining payload bytes spliced after signature
     *
     * We only build the synthetic Olympus container when there is a
     * minimum of control bytes; otherwise fall back to the plain
     * (data,size) mapping that keeps the recorded Apple PoC valid.
     */
    if (size < 9) {
        run_generic(data, size);
        return 0;
    }

    const uint8_t sel = data[0] % 5;
    const uint32_t mnote_data_off = (uint32_t)data[1] |
                                    ((uint32_t)data[2] << 8) |
                                    ((uint32_t)data[3] << 16) |
                                    ((uint32_t)data[4] << 24);
    const uint16_t payload_count = (uint16_t)((uint16_t)data[5] |
                                              ((uint16_t)data[6] << 8));
    const uint8_t verbyte = data[7];

    const uint8_t *extra = data + 8;
    size_t extra_len = size - 8;

    /* Vendor signatures understood by the Olympus loader family. */
    unsigned char sig[8];
    size_t sig_len = 0;
    switch (sel) {
        case 0: memcpy(sig, "OLYMP\0\0", 7); sig_len = 7; break; /* OLYMP + 0 + 0 */
        case 1: memcpy(sig, "SANYO\0\0", 7); sig_len = 7; break;
        case 2: memcpy(sig, "EPSON\0\0", 7); sig_len = 7; break;
        case 3: memcpy(sig, "Nikon\0", 6); sig_len = 6; break;  /* Nikon + '\0' */
        default: memcpy(sig, "OLYMP\0\0", 7); sig_len = 7; break;
    }

    /*
     * Build the MakerNote payload:
     *   [signature][verbyte][pad][entry count][extra fuzz bytes]
     * The loader reads shorts/longs relative to 6 + n->offset, so the
     * exact content beyond the signature is left to the fuzzer.
     */
    size_t mnote_len = sig_len + 4 + 2 + extra_len;
    unsigned char *mnote = (unsigned char *)malloc(mnote_len);
    if (!mnote) {
        run_generic(data, size);
        return 0;
    }
    size_t mp = 0;
    memcpy(mnote + mp, sig, sig_len); mp += sig_len;
    mnote[mp++] = verbyte;          /* version byte */
    mnote[mp++] = 0x00;
    mnote[mp++] = 0x00;
    mnote[mp++] = 0x00;
    put16(mnote + mp, payload_count); mp += 2;
    if (extra_len) { memcpy(mnote + mp, extra, extra_len); mp += extra_len; }

    /*
     * TIFF structure (Intel/little-endian):
     *   "Exif\0\0"  (6)                      EXIF header
     *   "II" 0x2a 0x00                        byte order + magic
     *   IFD0 offset = 8                        (4 bytes)
     *   -- TIFF base starts at offset 6 --
     *   IFD0:
     *     count = 1                            (2 bytes)
     *     entry: tag=MakerNote(0x927c) fmt=UNDEFINED(7)
     *            count=mnote_len offset=<mnote data pos>  (12 bytes)
     *     next IFD offset = 0                  (4 bytes)
     *   MakerNote data bytes (mnote_len)
     *
     * The MakerNote entry's data offset is what becomes
     * data->priv->offset_mnote and then the loader's n->offset. We splice
     * the fuzzer-controlled mnote_data_off directly into that field so the
     * Olympus loader sees an offset that may be inconsistent with the
     * buffer size -- exactly the trusted-offset assumption under test. The
     * actual data bytes are also written at a correct location so parsing
     * can proceed when the fuzzer supplies a consistent offset.
     */

    /* Offset (relative to TIFF base at +6) where mnote data physically sits. */
    const uint32_t ifd0_off = 8;           /* within TIFF base */
    const uint32_t ifd0_bytes = 2 + 12 + 4;
    const uint32_t mnote_tiff_off = ifd0_off + ifd0_bytes; /* real location */

    const size_t header_len = 6 /*Exif*/ + 2 /*II*/ + 2 /*magic*/ + 4 /*ifd0 ptr*/;
    const size_t tiff_base = 6; /* Exif header length; TIFF offsets relative here */
    const size_t total = header_len + ifd0_bytes + mnote_len;

    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) {
        free(mnote);
        run_generic(data, size);
        return 0;
    }
    memset(buf, 0, total);

    size_t pos = 0;
    memcpy(buf + pos, "Exif\0\0", 6); pos += 6;
    buf[pos++] = 'I'; buf[pos++] = 'I';
    put16(buf + pos, 0x002a); pos += 2;
    put32(buf + pos, ifd0_off); pos += 4;

    /* IFD0 begins at tiff_base + ifd0_off == 6 + 8 == 14 */
    size_t ifd0 = tiff_base + ifd0_off;
    put16(buf + ifd0, 1);                 /* one entry */
    unsigned char *entry = buf + ifd0 + 2;
    put16(entry + 0, 0x927c);             /* EXIF_TAG_MAKER_NOTE */
    put16(entry + 2, 7);                  /* EXIF_FORMAT_UNDEFINED */
    put32(entry + 4, (uint32_t)mnote_len);/* components / byte count */
    /*
     * Use the fuzzer-controlled offset. Keep it 32-bit as supplied so the
     * full range is reachable; parsing may reject it, but when it maps to
     * the real data location (mnote_tiff_off) the Olympus loader runs with
     * a consistent-looking but attacker-chosen offset.
     */
    put32(entry + 8, mnote_data_off);     /* attacker-controlled data offset */
    put32(buf + ifd0 + 2 + 12, 0);        /* next IFD = 0 */

    /* Physical MakerNote bytes at the "intended" location. */
    size_t mnote_phys = tiff_base + mnote_tiff_off;
    if (mnote_phys + mnote_len <= total) {
        memcpy(buf + mnote_phys, mnote, mnote_len);
    }

    /* Drive the synthetic Olympus container through the full public path. */
    run_generic(buf, total);

    /*
     * Second route: also feed the raw (data,size) so the recorded PoC
     * (and any mutation of it) still exercises the anchored Apple path.
     */
    run_generic(data, size);

    free(buf);
    free(mnote);
    return 0;
}