#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// Exercise the Canon maker-note load + value-getter path (H2).
//
// We construct a minimal EXIF header + TIFF + IFD0 that contains a single
// MakerNote tag (0x927c) whose UNDEFINED payload is a Canon-style maker note.
// exif_mnote_data_canon_identify() keys off the camera Make ("Canon") in IFD0
// plus the maker-note shape, so we also emit a Make tag = "Canon".
// The Canon maker-note body (tag count, per-entry format/components/offset)
// is spliced straight from the fuzz bytes so the fuzzer drives datao/o/dofs
// and the exif_get_short reads inside exif_mnote_data_canon_load.

static void put16le(unsigned char *p, unsigned v) { p[0]=v&0xff; p[1]=(v>>8)&0xff; }
static void put32le(unsigned char *p, unsigned v) {
    p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need some fuzz payload to fill the maker note body.
    if (size < 4) return 0;

    // --- Fixed scaffold pieces --------------------------------------------
    // "Exif\0\0" header (6) + TIFF header "II*\0" + IFD0 offset(=8) (8 bytes).
    // Layout within the TIFF block (offsets relative to start of "II"):
    //   0:  "II"            byte order (Intel)
    //   2:  2a 00           magic 0x002a
    //   4:  08 00 00 00     IFD0 at offset 8
    //   8:  IFD0
    //
    // IFD0 has 3 entries:
    //   - Make  (0x010f) ASCII  "Canon\0"   (6 bytes, in data area)
    //   - Model (0x0110) ASCII  "x\0"        (inline)
    //   - MakerNote (0x927c) UNDEFINED, count = mnote_len, offset -> mnote
    // IFD0 next-IFD offset = 0.

    // The Canon maker note body. Canon maker notes begin directly with the
    // 16-bit tag count (no vendor signature string); identify() relies on the
    // Make being "Canon". We let the fuzzer own the whole body.
    const unsigned char *payload = data;
    size_t payload_len = size;
    // Cap maker note body to keep things small & bounded.
    if (payload_len > 400) payload_len = 400;
    unsigned mnote_len = (unsigned)payload_len;
    if (mnote_len < 2) mnote_len = 2;

    // Strings in data area.
    const char make_str[]  = "Canon";  // 5 chars + NUL = 6
    const unsigned make_count = (unsigned)sizeof(make_str); // 6

    // Compute layout.
    // TIFF block begins at index 0 of "tiff" buffer.
    // IFD0 at offset 8.
    // Entry count (2) + 3*12 entries + 4 (next ifd) = 2+36+4 = 42 bytes.
    unsigned ifd0_off = 8;
    unsigned ifd0_bytes = 2 + 3*12 + 4; // 42
    unsigned data_area = ifd0_off + ifd0_bytes; // where variable data starts

    unsigned make_off = data_area;
    unsigned mnote_off = make_off + ((make_count + 1) & ~1u); // 2-align

    unsigned tiff_size = mnote_off + mnote_len;
    // round up a touch
    if (tiff_size & 1) tiff_size++;

    unsigned total = 6 + tiff_size; // "Exif\0\0" + tiff
    if (total < 32 || total > 70000) return 0;

    unsigned char *buf = (unsigned char *)calloc(1, total);
    if (!buf) return 0;

    // "Exif\0\0"
    buf[0]='E'; buf[1]='x'; buf[2]='i'; buf[3]='f'; buf[4]=0; buf[5]=0;

    unsigned char *tiff = buf + 6;

    // TIFF header
    tiff[0]='I'; tiff[1]='I';
    put16le(tiff+2, 0x002a);
    put32le(tiff+4, ifd0_off);

    // IFD0
    unsigned char *ifd = tiff + ifd0_off;
    put16le(ifd, 3); // 3 entries
    unsigned char *e = ifd + 2;

    // Entry 0: Make (0x010f) ASCII, count=make_count, value offset -> make_off
    put16le(e+0, 0x010f);           // tag
    put16le(e+2, 2);                // format ASCII
    put32le(e+4, make_count);       // components
    put32le(e+8, make_off);         // offset into tiff
    e += 12;

    // Entry 1: Model (0x0110) ASCII, count=2, inline "x\0"
    put16le(e+0, 0x0110);
    put16le(e+2, 2);
    put32le(e+4, 2);
    e[8]='x'; e[9]=0; e[10]=0; e[11]=0;
    e += 12;

    // Entry 2: MakerNote (0x927c) UNDEFINED, count=mnote_len, offset -> mnote
    put16le(e+0, 0x927c);
    put16le(e+2, 7);                // format UNDEFINED
    put32le(e+4, mnote_len);
    put32le(e+8, mnote_off);
    e += 12;

    // Next IFD offset = 0
    put32le(e, 0);

    // Make string
    memcpy(tiff + make_off, make_str, make_count);

    // Maker note body (fuzzer-owned). exif_mnote_data_canon_load reads a
    // 16-bit tag count at datao = 6 + n->offset, then entries at o += 12 with
    // per-entry format/components/offset all taken from here.
    memcpy(tiff + mnote_off, payload, payload_len);

    // --- Drive the real public API ----------------------------------------
    ExifData *ed = exif_data_new_from_data(buf, total);
    free(buf);
    if (!ed) return 0;

    // Open the NEW route: pull the maker note (Canon dialect) and run the
    // value-getter for every entry, which reaches mnote_canon_entry_get_value
    // / exif_get_short(entry->data) on attacker-shaped entry buffers.
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char vb[256];
            // Value stringification -> mnote_canon_entry_get_value
            exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
        }
        // Identity / description accessors on the loaded Canon md.
        for (int i = 0; i < num; ++i) {
            exif_mnote_data_get_name(mn, i);
            exif_mnote_data_get_title(mn, i);
            exif_mnote_data_get_description(mn, i);
            exif_mnote_data_get_id(mn, i);
        }
    }

    exif_data_unref(ed);
    return 0;
}