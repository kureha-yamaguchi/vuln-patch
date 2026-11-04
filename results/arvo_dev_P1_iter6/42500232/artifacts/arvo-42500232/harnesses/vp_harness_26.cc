#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Build a minimal, valid-looking EXIF/TIFF blob whose IFD0 carries a
 * MakerNote (tag 0x927C) that begins with an Olympus/Nikon identifier.
 * The fuzzer owns the version marker byte, entry count, and per-entry
 * offset/format bytes inside the MakerNote payload, so the Olympus
 * loader (exif_mnote_data_olympus_load) walks file-controlled offsets.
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
    /* Need at least a header-select byte plus some MakerNote payload. */
    if (size < 8) return 0;

    /* First fuzz byte selects the vendor identifier dialect so the
     * fuzzer starts inside the right branch of the Olympus loader. */
    unsigned char sel = data[0];
    const unsigned char *mn_payload = data + 1;
    size_t mn_payload_len = size - 1;

    /* Cap the spliced payload so we keep the container small/fast. */
    if (mn_payload_len > 4096) mn_payload_len = 4096;

    /* Choose the MakerNote identifier header. The olympus identify/load
     * variants key on these magic strings. */
    static const unsigned char olymp_hdr[8]  = {'O','L','Y','M','P',0,0,0};
    static const unsigned char nikon_hdr[8]  = {'N','i','k','o','n',0,0,0};
    static const unsigned char sanyo_hdr[8]  = {'S','A','N','Y','O',0,0,0};
    static const unsigned char epson_hdr[8]  = {'E','P','S','O','N',0,0,0};

    const unsigned char *hdr;
    size_t hdr_len = 8;
    switch (sel & 0x03) {
        case 0: hdr = olymp_hdr; break;
        case 1: hdr = nikon_hdr; break;
        case 2: hdr = sanyo_hdr; break;
        default: hdr = epson_hdr; break;
    }

    /* The MakerNote tag's value = identifier header + fuzz payload.
     * Keep the version byte region (just after the 6-byte magic) and
     * entry-count/offsets inside the fuzz-owned payload. */
    size_t mn_len = hdr_len + mn_payload_len;
    if (mn_len < 16) mn_len = 16;   /* ensure at least a plausible size */
    if (mn_len > 8192) mn_len = 8192;

    /* ---- Assemble the full EXIF blob ----
     * Layout:
     *   [0..5]   "Exif\0\0"
     *   [6..]    TIFF: "II" 0x2A 0x08000000  (IFD0 at offset 8 within TIFF)
     *   IFD0: count=1
     *     entry: tag=0x927C (MakerNote), type=7 (UNDEFINED),
     *            count=mn_len, valueoffset=<points past the IFD>
     *   next IFD offset = 0
     *   MakerNote bytes
     */
    const size_t EXIF_HDR = 6;
    const size_t TIFF_HDR = 8;          /* II 2A + ifd0 offset */
    const size_t IFD_COUNT = 2;
    const size_t IFD_ENTRY = 12;
    const size_t NEXT_IFD = 4;
    const size_t ifd_size = IFD_COUNT + IFD_ENTRY + NEXT_IFD;

    /* TIFF-relative offset where the MakerNote value is stored. */
    size_t tiff_ifd0_off = 8;           /* IFD0 begins here in TIFF space */
    size_t tiff_mn_off = tiff_ifd0_off + ifd_size;

    size_t total = EXIF_HDR + TIFF_HDR + ifd_size + mn_len;
    unsigned char *blob = (unsigned char *)malloc(total);
    if (!blob) return 0;
    memset(blob, 0, total);

    unsigned char *p = blob;

    /* EXIF header */
    memcpy(p, "Exif\0\0", 6);
    p += EXIF_HDR;

    /* TIFF header (little endian) */
    unsigned char *tiff = p;
    tiff[0] = 'I'; tiff[1] = 'I';
    put16le(tiff + 2, 0x002A);
    put32le(tiff + 4, (uint32_t)tiff_ifd0_off);

    /* IFD0 */
    unsigned char *ifd0 = tiff + tiff_ifd0_off;
    put16le(ifd0, 1);                       /* entry count = 1 */
    unsigned char *entry = ifd0 + 2;
    put16le(entry + 0, 0x927C);             /* MakerNote tag */
    put16le(entry + 2, 7);                  /* type = UNDEFINED */
    put32le(entry + 4, (uint32_t)mn_len);   /* component count */
    put32le(entry + 8, (uint32_t)tiff_mn_off); /* value offset (TIFF rel) */
    unsigned char *next = entry + 12;
    put32le(next, 0);                        /* no IFD1 */

    /* MakerNote value: identifier header + fuzz-owned payload */
    unsigned char *mn = tiff + tiff_mn_off;
    memcpy(mn, hdr, hdr_len);
    if (mn_payload_len)
        memcpy(mn + hdr_len, mn_payload, mn_payload_len);
    /* remaining bytes (if mn_len > hdr+payload) stay zero */

    /* ---- Route 1: drive via exif_loader (different public entry point
     * than exif_data_new_from_data) into exif_data_load_data ->
     * interpret_maker_note -> exif_mnote_data_olympus_load. ---- */
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        /* Feed the blob in two writes to exercise the loader's state
         * machine, then obtain the parsed ExifData. */
        size_t half = total / 2;
        if (half == 0) half = total;
        exif_loader_write(loader, blob, (unsigned int)half);
        if (half < total)
            exif_loader_write(loader, blob + half, (unsigned int)(total - half));

        ExifData *ldata = exif_loader_get_data(loader);
        if (ldata) {
            /* Exercise the MakerNote value extraction path (olympus
             * entry get-value consumer sibling). */
            ExifMnoteData *mnd = exif_data_get_mnote_data(ldata);
            if (mnd) {
                int num = exif_mnote_data_count(mnd);
                for (int i = 0; i < num; ++i) {
                    char vbuf[256];
                    exif_mnote_data_get_value(mnd, i, vbuf, sizeof(vbuf));
                }
            }
            exif_data_unref(ldata);
        }
        exif_loader_unref(loader);
    }

    /* ---- Route 2: anchor path via exif_data_new_from_data, matching
     * the reference harness's bytes-to-API mapping shape so the recorded
     * PoC remains a valid seed and the Olympus loader is driven again
     * with the file-controlled offsets. ---- */
    ExifData *image = exif_data_new_from_data(blob, (unsigned int)total);
    if (image) {
        ExifMnoteData *mn2 = exif_data_get_mnote_data(image);
        if (mn2) {
            int num = exif_mnote_data_count(mn2);
            for (int i = 0; i < num; ++i) {
                char vbuf[256];
                exif_mnote_data_get_value(mn2, i, vbuf, sizeof(vbuf));
            }
        }
        exif_data_fix(image);
        exif_data_unref(image);
    }

    free(blob);
    return 0;
}