#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// H3: exif_mnote_data_fuji_load via the Fuji MakerNote branch.
//
// Primary route (keeps the reference harness's exact byte-to-API mapping so the
// recorded PoC still drives exif_data_new_from_data(data, size) immediately):
// we hand (data, size) verbatim to exif_data_new_from_data and then exercise
// the mnote path the same way mnote_dump does.
//
// NEW ROUTE around the anchor: before the verbatim parse, we build a Fuji-
// identified Exif container in-harness (FUJIFILM MAKE + 0x927C MakerNote whose
// body begins "FUJIFILM" followed by a 4-byte IFD offset that the fuzzer owns),
// and we feed it through the *streaming* exif_loader API (exif_loader_write /
// exif_loader_get_data) rather than exif_data_new_from_data. That drives the
// Fuji loader's datao += exif_get_long(buf+datao+8) offset arithmetic with
// fuzzer-controlled offset/count/entry bytes, reaching exif_get_short /
// exif_get_sshort via a public entry point no accepted harness has used for
// this region (exif_loader_write feeding the Fuji branch).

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

// Little-endian helpers for building the TIFF container.
static void put16(unsigned char *p, unsigned v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32(unsigned char *p, unsigned v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

// Build a Fuji-identified Exif blob. The fuzzer owns the MakerNote internal
// long-offset, tag count and entry bytes. Returns malloc'd buffer (caller frees)
// and sets *out_len.
static unsigned char *build_fuji(const uint8_t *data, size_t size,
                                 unsigned int *out_len) {
    // Layout (all little-endian / Intel):
    //   [0..5]   "Exif\0\0"
    //   [6..]    TIFF: "II" 0x2a00 offset=8
    //   IFD0 at offset 8 (relative to TIFF start, which is byte 6):
    //       count = 2 entries
    //       entry0: MAKE (0x010f) ASCII "FUJIFILM\0"  (9 bytes, stored out of line)
    //       entry1: MakerNote (0x927c) UNDEFINED, body "FUJIFILM" + internal
    //               directory, stored out of line
    //       next IFD offset = 0
    //
    // We keep fixed scaffold bytes and splice fuzz bytes into the MakerNote
    // internal offset / count / entry region.

    const char *exifhdr = "Exif\0\0";
    // The MakerNote body: "FUJIFILM" (8) + 4-byte IFD offset + directory.
    // We give the fuzzer control of the 4-byte offset and the directory bytes.
    // Reserve room: header(8) + offset(4) + up to a chunk of fuzz payload.
    size_t mn_fuzz = size;
    if (mn_fuzz > 400) mn_fuzz = 400;
    // MakerNote body size.
    size_t mn_body = 8 /*FUJIFILM*/ + 4 /*offset*/ + mn_fuzz;
    if (mn_body < 8 + 4 + 2) mn_body = 8 + 4 + 2;

    const char *make_str = "FUJIFILM";
    size_t make_len = 9; // includes NUL

    // TIFF portion starts at byte 6. All IFD offsets are relative to byte 6.
    // IFD0 at TIFF-offset 8.
    // IFD0 structure: 2 bytes count + 2*12 entries + 4 bytes next.
    size_t ifd0_off = 8;
    size_t ifd0_size = 2 + 2 * 12 + 4;
    size_t make_data_off = ifd0_off + ifd0_size;            // make string
    size_t mn_data_off = make_data_off + make_len;          // makernote body
    // pad make_data_off/mn_data_off parity not required.

    size_t tiff_size = mn_data_off + mn_body;
    size_t total = 6 + tiff_size;

    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) { *out_len = 0; return NULL; }
    memset(buf, 0, total);

    // Exif header
    memcpy(buf, exifhdr, 6);

    unsigned char *tiff = buf + 6;
    // TIFF header: "II", 0x002a, IFD0 offset
    tiff[0] = 'I'; tiff[1] = 'I';
    put16(tiff + 2, 0x002a);
    put32(tiff + 4, (unsigned)ifd0_off);

    // IFD0
    unsigned char *ifd0 = tiff + ifd0_off;
    put16(ifd0, 2); // 2 entries
    unsigned char *e0 = ifd0 + 2;
    unsigned char *e1 = e0 + 12;
    unsigned char *next = e1 + 12;
    put32(next, 0); // no IFD1

    // entry0: MAKE 0x010f, ASCII (format 2), count=make_len, offset=make_data_off
    put16(e0 + 0, 0x010f);
    put16(e0 + 2, 2);
    put32(e0 + 4, (unsigned)make_len);
    put32(e0 + 8, (unsigned)make_data_off);

    // entry1: MakerNote 0x927c, UNDEFINED (format 7), count=mn_body, offset=mn_data_off
    put16(e1 + 0, 0x927c);
    put16(e1 + 2, 7);
    put32(e1 + 4, (unsigned)mn_body);
    put32(e1 + 8, (unsigned)mn_data_off);

    // MAKE string data
    memcpy(tiff + make_data_off, make_str, 8);
    tiff[make_data_off + 8] = 0;

    // MakerNote body: "FUJIFILM" + fuzzer-owned offset + fuzzer directory
    unsigned char *mn = tiff + mn_data_off;
    memcpy(mn, "FUJIFILM", 8);

    // 4-byte internal offset: carve from fuzz bytes if available, else 12.
    unsigned int internal_off = 12;
    if (size >= 4) {
        internal_off = (unsigned)data[0] |
                       ((unsigned)data[1] << 8) |
                       ((unsigned)data[2] << 16) |
                       ((unsigned)data[3] << 24);
    }
    put32(mn + 8, internal_off); // fuji loader reads buf+datao+8 => this field

    // Remaining MakerNote body filled from fuzz payload (tag count + entries).
    if (mn_fuzz > 0) {
        memcpy(mn + 12, data, mn_fuzz);
    }

    *out_len = (unsigned int)total;
    return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- NEW ROUTE: streaming loader on a Fuji-identified container ----
    // This reaches exif_data_load_data -> interpret_maker_note ->
    // exif_mnote_data_fuji_load through exif_loader_write/get_data, a public
    // entry point no accepted harness uses for this region. The fuzzer owns
    // the Fuji MakerNote internal offset/count/entry bytes.
    {
        unsigned int blen = 0;
        unsigned char *fuji = build_fuji(data, size, &blen);
        if (fuji && blen) {
            ExifLoader *ld = exif_loader_new();
            if (ld) {
                // Feed in two chunks to exercise the streaming reassembly path.
                unsigned int half = blen / 2;
                if (half == 0) half = blen;
                exif_loader_write(ld, fuji, half);
                if (half < blen)
                    exif_loader_write(ld, fuji + half, blen - half);
                ExifData *ed = exif_loader_get_data(ld);
                if (ed) {
                    // Drive the parsed Fuji MakerNote through value extraction,
                    // reaching mnote_fuji_entry_get_value / exif_get_short.
                    mnote_dump(ed);
                    exif_data_unref(ed);
                }
                exif_loader_unref(ld);
            }
            free(fuji);
        }
    }

    // ---- ANCHOR: verbatim PoC byte-to-API mapping (unchanged) ----
    // The recorded PoC crashes here exactly as in the reference harness.
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
        exif_data_get_mnote_data(image);
        mnote_dump(image);
        exif_data_unref(image);
    }

    return 0;
}