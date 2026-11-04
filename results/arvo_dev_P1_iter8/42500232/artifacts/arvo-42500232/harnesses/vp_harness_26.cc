#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// Build a minimal EXIF blob whose IFD0 contains a MakerNote tag holding a
// Canon-style maker note, so exif_mnote_data_canon_identify() selects the
// Canon loader (exif_mnote_data_canon_load) via interpret_maker_note().
// Canon is identified by maker == "Canon" (EXIF_TAG_MAKE) plus a plausible
// maker-note structure; we supply a Make entry = "Canon" and let the fuzzer
// own the maker-note tag count and per-entry fields.
static void put16(unsigned char *p, uint16_t v) { p[0] = v & 0xff; p[1] = v >> 8; }
static void put32(unsigned char *p, uint32_t v) {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

static void explore_canon(const uint8_t *data, size_t size) {
    // Carve controlling fields for the Canon maker note from the fuzz bytes.
    // c = tag count (the field that Canon's loader bounds only loosely);
    // entry format/components/offsets come straight from the payload.
    uint16_t canon_c = 0;
    if (size >= 2) canon_c = (uint16_t)((data[0]) | (data[1] << 8));

    // Payload bytes for the maker-note body come after the first few.
    const uint8_t *payload = (size > 4) ? data + 4 : data;
    size_t paylen = (size > 4) ? size - 4 : 0;

    // ---- Assemble the TIFF container ----
    // Layout (Intel byte order):
    //   "Exif\0\0"                         (6)   EXIF app marker header
    //   "II" 0x2a00 offset=8               (8)   TIFF header
    //   IFD0: n entries, then next-IFD ptr
    // We place two entries: Make (0x010f) = "Canon\0", and MakerNote (0x927c).
    //
    // The MakerNote value contains the raw Canon maker-note body:
    //   [uint16 count][count * 12-byte entries ...]
    // The Canon loader uses n->offset (set from the MakerNote entry's data
    // offset within the TIFF), then reads entries at 6 + n->offset.

    unsigned char hdr[6] = { 'E','x','i','f', 0, 0 };

    // Build maker-note body.
    unsigned char mn[600];
    size_t mnlen = 0;
    put16(mn + mnlen, canon_c); mnlen += 2;
    // Each entry is 12 bytes: tag(2) format(2) comps(4) value/offset(4).
    // Fill from payload so the fuzzer controls format/components/offsets.
    unsigned int want_entries = canon_c;
    if (want_entries > 40) want_entries = 40; // keep body bounded
    for (unsigned int i = 0; i < want_entries && mnlen + 12 <= sizeof(mn); i++) {
        for (int b = 0; b < 12; b++) {
            size_t pi = (size_t)i * 12 + b;
            mn[mnlen + b] = (pi < paylen) ? payload[pi] : 0;
        }
        mnlen += 12;
    }

    // Make value: "Canon\0"
    const char make_str[] = "Canon";
    unsigned int make_len = (unsigned int)sizeof(make_str); // includes NUL

    // Compute layout offsets (from TIFF start = after 6-byte EXIF header).
    // TIFF header = 8 bytes. IFD0 follows at offset 8.
    // IFD0: 2 (count) + 2*12 (entries) + 4 (next ptr) = 30 bytes => ends at 8+30=38.
    const unsigned int tiff_ifd0 = 8;
    const unsigned int n_entries = 2;
    unsigned int ifd0_size = 2 + n_entries * 12 + 4;
    unsigned int data_area = tiff_ifd0 + ifd0_size; // 38

    unsigned int make_off = data_area;              // where "Canon\0" sits
    unsigned int mn_off = make_off + make_len;      // where maker note body sits

    // Total TIFF size.
    unsigned int tiff_total = mn_off + (unsigned int)mnlen;

    size_t total = 6 + tiff_total;
    if (total > 16384) return; // guard
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return;
    memset(buf, 0, total);

    // EXIF app header.
    memcpy(buf, hdr, 6);
    unsigned char *tiff = buf + 6;

    // TIFF header (Intel).
    tiff[0] = 'I'; tiff[1] = 'I';
    put16(tiff + 2, 0x002a);
    put32(tiff + 4, tiff_ifd0);

    // IFD0.
    unsigned char *ifd = tiff + tiff_ifd0;
    put16(ifd, n_entries);
    unsigned char *e0 = ifd + 2;       // Make
    unsigned char *e1 = ifd + 2 + 12;  // MakerNote
    unsigned char *nextptr = ifd + 2 + 24;

    // Entry 0: Make (0x010f), ASCII (format 2), count = make_len, offset.
    put16(e0 + 0, 0x010f);
    put16(e0 + 2, 2);
    put32(e0 + 4, make_len);
    put32(e0 + 8, make_off);
    memcpy(tiff + make_off, make_str, make_len);

    // Entry 1: MakerNote (0x927c), UNDEFINED (format 7), count = mnlen, offset.
    put16(e1 + 0, 0x927c);
    put16(e1 + 2, 7);
    put32(e1 + 4, (uint32_t)mnlen);
    put32(e1 + 8, mn_off);
    memcpy(tiff + mn_off, mn, mnlen);

    // Next IFD pointer = 0.
    put32(nextptr, 0);

    // Drive the Canon route: parse, which runs interpret_maker_note ->
    // exif_mnote_data_canon_identify -> exif_mnote_data_canon_load ->
    // exif_get_short on buf + datao with attacker-controlled offset/count.
    ExifData *ed = exif_data_new_from_data(buf, (unsigned int)total);
    if (ed) {
        // Exercise the loaded maker-note values too (mnote_canon_entry_get_value).
        ExifMnoteData *mnd = exif_data_get_mnote_data(ed);
        if (mnd) {
            int num = exif_mnote_data_count(mnd);
            for (int i = 0; i < num; i++) {
                char vbuf[256];
                exif_mnote_data_get_value(mnd, i, vbuf, sizeof(vbuf));
            }
        }
        exif_data_unref(ed);
    }

    free(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // 1) EXPLORE: drive the same fuzz bytes through a Canon-dialect container,
    //    opening the exif_mnote_data_canon_load route before the anchor.
    explore_canon(data, size);

    // 2) ANCHOR: feed the raw PoC bytes to the public API exactly as the
    //    reference harness does, so the seeded PoC still reaches the known site.
    ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
    if (image) {
        exif_data_get_mnote_data(image);

        // light exercise of entry stringification path
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; i++) {
                char b[512];
                exif_mnote_data_get_value(mn, i, b, sizeof(b));
            }
        }

        unsigned char *obuf = nullptr;
        unsigned int osz = 0;
        exif_data_save_data(image, &obuf, &osz);
        free(obuf);
        exif_data_fix(image);
        exif_data_unref(image);
    }

    return 0;
}