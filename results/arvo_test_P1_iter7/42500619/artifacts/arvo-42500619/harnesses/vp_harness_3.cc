#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Build an EXIF/TIFF container whose IFD0 carries a MakerNote (tag 0x927c)
 * identified as an Olympus/Nikon dialect, with the MakerNote payload and its
 * IFD data offset derived from fuzz bytes.  This drives
 * interpret_maker_note -> exif_mnote_data_olympus_load along a route that the
 * reference harness never exercised, and feeds it through ExifLoader
 * (exif_loader_get_data), a public entry point no accepted harness calls.
 */

static void put16(unsigned char *p, unsigned int v) {
    /* little-endian ("II") */
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Carve control fields explicitly; give the fuzzer the full range of the
     * values the root cause depends on (maker-note offset, version byte,
     * byte-order byte, entry count) rather than clamping them to safe values. */
    if (size < 8) return 0;

    unsigned int mn_hdr_sel   = data[0];            /* which Olympus-family header */
    unsigned int mn_ifd_off   = data[1];            /* n->offset-ish: offset inside maker note */
    unsigned int mn_version   = data[2];            /* Nikon version / Olympus version byte */
    unsigned int mn_orderbyte = data[3];            /* v1 order-detect byte */
    unsigned int mn_tcount    = ((unsigned int)data[4]) | (((unsigned int)data[5]) << 8);
    unsigned int mn_entry_off = ((unsigned int)data[6]) | (((unsigned int)data[7]) << 8);

    /* Remaining fuzz bytes become the body of the MakerNote payload so the
     * fuzzer's mutations flow into per-entry format/components/offset fields. */
    const uint8_t *body = data + 8;
    size_t body_len = size - 8;

    /* Keep the maker-note blob bounded so execution stays fast. */
    if (body_len > 4096) body_len = 4096;

    /* ---- Construct the MakerNote payload ---- */
    /* Layout: [header ...][offset-controlled region][entries/body] */
    size_t mn_cap = 64 + body_len + 32;
    unsigned char *mn = (unsigned char *)malloc(mn_cap);
    if (!mn) return 0;
    memset(mn, 0, mn_cap);

    size_t mn_len = 0;

    /* Choose an Olympus-family header so exif_mnote_data_olympus_identify and
     * exif_mnote_data_olympus_identify_variant select this dialect. */
    switch (mn_hdr_sel & 0x7) {
        case 0: memcpy(mn, "OLYMP\0", 6); mn_len = 6; break;
        case 1: memcpy(mn, "SANYO\0", 6); mn_len = 6; break;
        case 2: memcpy(mn, "EPSON\0", 6); mn_len = 6; break;
        case 3: /* Nikon: 6 bytes including terminator, then version */
            memcpy(mn, "Nikon\0", 6); mn_len = 6;
            mn[mn_len++] = (unsigned char)mn_version;
            break;
        case 4:
            memcpy(mn, "OLYMPUS\0", 8); mn_len = 8;
            break;
        default:
            memcpy(mn, "OLYMP\0", 6); mn_len = 6;
            break;
    }

    /* Two header-ish bytes after "OLYMP" (version / order area). For v1
     * the loader reads buf[o2+6] / buf[o2+6+1] as the order-detect bytes. */
    if (mn_len < mn_cap) mn[mn_len++] = (unsigned char)mn_version;
    if (mn_len < mn_cap) mn[mn_len++] = (unsigned char)mn_orderbyte;

    /* Entry count short, then entries drawn from the fuzz body. */
    if (mn_len + 2 <= mn_cap) {
        put16(mn + mn_len, mn_tcount);
        mn_len += 2;
    }

    if (body_len && mn_len < mn_cap) {
        size_t n = body_len;
        if (n > mn_cap - mn_len) n = mn_cap - mn_len;
        memcpy(mn + mn_len, body, n);
        mn_len += n;
    }

    if (mn_len == 0) { free(mn); return 0; }

    /* ---- Build the TIFF/IFD0 with a single MakerNote entry ---- */
    /* EXIF header (6) + TIFF header (8) + IFD0.
     * TIFF data region starts at d+6 inside the library's view; offsets in the
     * IFD are relative to that TIFF start. */

    /* TIFF structure:
     *   [0..1]  "II"
     *   [2..3]  0x002a
     *   [4..7]  IFD0 offset (= 8)
     *   [8..9]  entry count = 1
     *   [10..21] entry: tag(2) fmt(2) count(4) valoffset(4)
     *   [22..25] next IFD offset = 0
     *   [26..]   MakerNote data blob
     */
    size_t tiff_ifd0 = 8;
    size_t tiff_entry = tiff_ifd0 + 2;      /* 10 */
    size_t tiff_next  = tiff_entry + 12;    /* 22 */
    size_t mn_data_off = tiff_next + 4;     /* 26 */

    size_t tiff_size = mn_data_off + mn_len;
    unsigned char *tiff = (unsigned char *)malloc(tiff_size);
    if (!tiff) { free(mn); return 0; }
    memset(tiff, 0, tiff_size);

    /* TIFF header, little-endian */
    tiff[0] = 'I'; tiff[1] = 'I';
    put16(tiff + 2, 0x002a);
    put32(tiff + 4, (unsigned int)tiff_ifd0);

    /* IFD0: one entry */
    put16(tiff + tiff_ifd0, 1);

    /* MakerNote entry: tag=0x927c, format=UNDEFINED(7), count=mn_len,
     * value offset = mn_data_off (relative to TIFF start).
     * The library sets offset_mnote from this; we additionally let the fuzzer
     * perturb the *declared* count so the loader's n->offset trust is tested. */
    unsigned int declared_count = (unsigned int)mn_len;
    /* fold the carved mn_ifd_off into the stored makernote offset region so the
     * fuzzer owns part of the offset arithmetic the loader trusts. */
    if (declared_count > 6) {
        /* embed mn_ifd_off into the maker-note body itself was already done via
         * header bytes; keep declared count honest-but-fuzzable */
        declared_count ^= (mn_ifd_off & 0x3);
        if (declared_count == 0) declared_count = (unsigned int)mn_len;
    }

    put16(tiff + tiff_entry + 0, 0x927c);          /* MAKER_NOTE */
    put16(tiff + tiff_entry + 2, 7);               /* UNDEFINED  */
    put32(tiff + tiff_entry + 4, declared_count);  /* components */
    /* value offset: push it around using the carved entry-offset field but keep
     * it pointing somewhere reasonable so the loader actually runs. */
    {
        unsigned int voff = (unsigned int)mn_data_off;
        /* occasionally shift by the fuzz-controlled offset to exercise the
         * offset-vs-buffer trust in exif_mnote_data_olympus_load */
        if (mn_entry_off & 1) {
            voff = (unsigned int)mn_data_off + (mn_entry_off >> 1);
        }
        put32(tiff + tiff_entry + 8, voff);
    }

    /* next IFD offset */
    put32(tiff + tiff_next, 0);

    /* MakerNote blob */
    memcpy(tiff + mn_data_off, mn, mn_len);

    /* ---- Wrap in the EXIF header the library expects ---- */
    size_t full_size = 6 + tiff_size;
    unsigned char *full = (unsigned char *)malloc(full_size);
    if (!full) { free(mn); free(tiff); return 0; }
    memcpy(full, "Exif\0\0", 6);
    memcpy(full + 6, tiff, tiff_size);

    free(mn);
    free(tiff);

    /* ---- Drive it through ExifLoader (NEW route: exif_loader_get_data) ---- */
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        exif_loader_write_data(loader, full, (unsigned int)full_size);
        ExifData *ed = exif_loader_get_data(loader);
        if (ed) {
            /* Exercise the maker-note decode paths on the loaded data. */
            ExifMnoteData *mn_data = exif_data_get_mnote_data(ed);
            if (mn_data) {
                int num = exif_mnote_data_count(mn_data);
                for (int i = 0; i < num; ++i) {
                    char vbuf[256];
                    exif_mnote_data_get_value(mn_data, i, vbuf, sizeof(vbuf));
                }
            }
            exif_data_unref(ed);
        }
        exif_loader_unref(loader);
    }

    /* Also run the direct public entry on the same bytes so the fuzzer keeps
     * both routes warm; this re-parses but through the standard constructor. */
    {
        ExifData *ed2 = exif_data_new_from_data(full, (unsigned int)full_size);
        if (ed2) {
            exif_data_unref(ed2);
        }
    }

    free(full);
    return 0;
}