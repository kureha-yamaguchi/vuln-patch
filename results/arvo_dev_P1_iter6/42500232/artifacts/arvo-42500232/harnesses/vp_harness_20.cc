#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>

// Build an Exif/TIFF container whose MakerNote (tag 0x927C) is Fuji-identified
// ("FUJIFILM" magic), so interpret_maker_note() selects exif_mnote_data_fuji_new
// and exif_mnote_data_fuji_load() runs on the MakerNote bytes. The fuzzer owns
// the Fuji IFD long-offset, tag count and entry fields spliced in below.
//
// Layout of the TIFF part (after the 6-byte "Exif\0\0" header):
//   0 : "II"            byte order (Intel)
//   2 : 0x2a 0x00       magic
//   4 : 08 00 00 00     IFD0 offset = 8
//   8 : tag count = 2   (MAKE + MAKERNOTE)
//  10 : entry MAKE       tag 0x010F, ASCII, count 9, value offset -> "FUJIFILM\0"
//  22 : entry MAKERNOTE  tag 0x927C, UNDEFINED, count = mnote_len, offset -> mnote
//  34 : next IFD offset = 0
//  38 : "FUJIFILM\0"     (9 bytes) make string
//  47 : MakerNote blob   "FUJIFILM" + 4-byte IFD offset + fuji IFD (fuzzer owned)

static void put16(unsigned char *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void put32(unsigned char *p, uint32_t v) {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- Metamorphic oracle on the raw get/put long round-trip. ----
    // exif_get_long must be the exact inverse of a little-endian 4-byte encode
    // for ANY correct implementation. This is the primitive the Fuji loader
    // trusts when it does datao += exif_get_long(buf+datao+8). If it ever
    // disagrees, the overflow checks downstream are built on sand.
    if (size >= 4) {
        unsigned char tmp[4];
        memcpy(tmp, data, 4);
        ExifLong gl = exif_get_long(tmp, EXIF_BYTE_ORDER_INTEL);
        uint32_t ref = (uint32_t)tmp[0] | ((uint32_t)tmp[1] << 8) |
                       ((uint32_t)tmp[2] << 16) | ((uint32_t)tmp[3] << 24);
        if ((uint32_t)gl != ref) {
            fprintf(stderr, "[oracle:fuji-getlong] exif_get_long disagrees with LE decode: %u != %u\n",
                    (unsigned)gl, (unsigned)ref);
            std::abort();
        }
    }

    // ---- Build the Fuji MakerNote container, fuzzer owns the Fuji IFD. ----
    // The fuzzer's bytes become the body of the Fuji MakerNote IFD area, so
    // mutations directly control:
    //   - the 4-byte IFD offset inside the Fuji MakerNote (buf+datao+8 long)
    //   - the tag count short
    //   - per-entry format/components/offsets
    // which is exactly the state exif_mnote_data_fuji_load trusts.

    // The Fuji MakerNote begins with "FUJIFILM" (8 bytes) then a 4-byte offset.
    // We give the whole remaining fuzz input as the fuji payload after the magic.
    static const unsigned char FUJI_MAGIC[8] = { 'F','U','J','I','F','I','L','M' };
    const size_t fuji_magic_len = 8;

    // Carve a 4-byte "internal IFD offset" from the first bytes if present,
    // otherwise default so the loader keeps parsing. The loader reads this via
    // exif_get_long(buf + datao + 8) where datao = 6 + n->offset.
    // n->offset is set from priv->offset_mnote = position of the MakerNote tag
    // value within the TIFF block. We let the fuzzer own both the internal
    // offset and the rest of the Fuji IFD contents.

    // Make string "FUJIFILM\0"
    static const unsigned char make_str[9] = { 'F','U','J','I','F','I','L','M', 0 };

    // The Fuji MakerNote payload = magic(8) + fuzz input (offset+count+entries).
    // Guarantee at least room for the 4-byte offset by padding with fuzz or 0.
    size_t fuji_body_len = size;          // fuzzer-owned tail
    size_t mnote_len = fuji_magic_len + fuji_body_len;
    if (mnote_len < fuji_magic_len + 4) {
        mnote_len = fuji_magic_len + 4;   // ensure the +8 long read has backing in buffer
    }

    // TIFF block sizes.
    const size_t exif_hdr_len = 6;        // "Exif\0\0"
    const size_t tiff_ifd0_start = 8;     // IFD0 at offset 8 inside TIFF block
    const size_t num_entries = 2;
    const size_t entries_bytes = 2 /*count*/ + num_entries * 12 + 4 /*next ifd*/;
    const size_t make_val_off = tiff_ifd0_start + entries_bytes;    // where make_str goes
    const size_t mnote_val_off = make_val_off + sizeof(make_str);   // where mnote blob goes

    const size_t tiff_len = mnote_val_off + mnote_len;
    const size_t total_len = exif_hdr_len + tiff_len;

    unsigned char *blob = (unsigned char *)malloc(total_len);
    if (!blob) return 0;
    memset(blob, 0, total_len);

    // Exif header.
    memcpy(blob, "Exif\0\0", 6);
    unsigned char *tiff = blob + exif_hdr_len;

    // TIFF header.
    tiff[0] = 'I'; tiff[1] = 'I';
    put16(tiff + 2, 0x002a);
    put32(tiff + 4, (uint32_t)tiff_ifd0_start);

    // IFD0.
    unsigned char *ifd0 = tiff + tiff_ifd0_start;
    put16(ifd0, (uint16_t)num_entries);

    // Entry 0: MAKE (0x010F), ASCII (2), count 9, value offset -> make_val_off.
    unsigned char *e0 = ifd0 + 2;
    put16(e0 + 0, 0x010F);
    put16(e0 + 2, 2);                       // ASCII
    put32(e0 + 4, (uint32_t)sizeof(make_str));
    put32(e0 + 8, (uint32_t)make_val_off);

    // Entry 1: MAKER_NOTE (0x927C), UNDEFINED (7), count mnote_len, offset -> mnote_val_off.
    unsigned char *e1 = ifd0 + 2 + 12;
    put16(e1 + 0, 0x927C);
    put16(e1 + 2, 7);                       // UNDEFINED
    put32(e1 + 4, (uint32_t)mnote_len);
    put32(e1 + 8, (uint32_t)mnote_val_off);

    // Next IFD offset = 0.
    put32(ifd0 + 2 + num_entries * 12, 0);

    // Make string.
    memcpy(tiff + make_val_off, make_str, sizeof(make_str));

    // MakerNote blob: FUJIFILM magic then fuzzer-owned body.
    unsigned char *mn = tiff + mnote_val_off;
    memcpy(mn, FUJI_MAGIC, fuji_magic_len);
    if (fuji_body_len) {
        memcpy(mn + fuji_magic_len, data, fuji_body_len);
    }
    // remainder (if padded) already zero from memset.

    // ---- Route A: byte-streamed loader entry point (distinct from
    //      exif_data_new_from_data). exif_loader_write feeds the whole blob,
    //      exif_loader_get_data parses it -> interpret_maker_note ->
    //      exif_mnote_data_fuji_load. ----
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        exif_loader_write(loader, blob, (unsigned int)total_len);
        ExifData *ed = exif_loader_get_data(loader);
        if (ed) {
            // Drive the Fuji MakerNote value-extraction path, exercising
            // mnote_fuji_entry_get_value / exif_get_short on entry->data.
            ExifMnoteData *mnote = exif_data_get_mnote_data(ed);
            if (mnote) {
                int cnt = exif_mnote_data_count(mnote);
                for (int i = 0; i < cnt; ++i) {
                    char vbuf[256];
                    exif_mnote_data_get_value(mnote, i, vbuf, sizeof(vbuf));
                }
            }
            exif_data_unref(ed);
        }
        exif_loader_unref(loader);
    }

    free(blob);
    return 0;
}