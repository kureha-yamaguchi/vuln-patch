#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// H1: exif_mnote_data_apple_load.
// Build an Exif/TIFF container whose IFD0 carries tag 0x927C (MakerNote,
// UNDEFINED) with an Apple-iOS MakerNote blob. The fuzzer owns the MakerNote
// length, the tag-count field and the per-entry bytes, so the computed
// ofs = d->offset + 6 and the per-entry dofs/dsize can be pushed past buf_size
// along the same unvalidated path the recorded PoC hit — but we reach the load
// here via BOTH exif_data_new_from_data AND the exif_loader_* streaming path,
// opening a second route into exif_data_load_data -> interpret_maker_note.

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
    // Two modes: if the fuzzer-mutated input already looks like a full Exif
    // container (starts with "Exif\0\0"), feed it verbatim so the recorded PoC
    // and its mutations pass straight through unmodified (anchor preserved).
    // Otherwise synthesize an Apple-MakerNote container around the fuzz bytes.

    if (size >= 6 && memcmp(data, "Exif\0\0", 6) == 0) {
        // Anchor route: raw container through exif_data_new_from_data.
        ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
        if (image) {
            ExifMnoteData *mn = exif_data_get_mnote_data(image);
            unsigned int c1 = 0;
            if (mn) c1 = (unsigned int)exif_mnote_data_count(mn);

            // NEW ROUTE: stream the same bytes through the loader entry point.
            ExifLoader *loader = exif_loader_new();
            if (loader) {
                exif_loader_write(loader, (unsigned char *)data, (unsigned int)size);
                ExifData *image2 = exif_loader_get_data(loader);
                if (image2) {
                    ExifMnoteData *mn2 = exif_data_get_mnote_data(image2);
                    unsigned int c2 = 0;
                    if (mn2) c2 = (unsigned int)exif_mnote_data_count(mn2);
                    // Metamorphic: the two public parse entry points parse the
                    // identical byte buffer; the MakerNote tag count they derive
                    // must agree for any correct implementation.
                    if (mn && mn2 && c1 != c2) {
                        fprintf(stderr,
                            "[oracle:mnote-count-parse-disagree] "
                            "new_from_data=%u loader=%u\n", c1, c2);
                        std::abort();
                    }
                    exif_data_unref(image2);
                }
                exif_loader_unref(loader);
            }
            exif_data_unref(image);
        }
        return 0;
    }

    // Synthesis route: carve controlling fields from the fuzz bytes and splice
    // them into an Apple MakerNote. We leave tag-count, offset and entry bytes
    // under the fuzzer's control (no clamping to safe values).
    if (size < 8) return 0;

    // Fuzzer-controlled fields.
    uint16_t mn_tcount = (uint16_t)(data[0] | (data[1] << 8)); // raw tag count
    unsigned char order_marker0 = (data[2] & 1) ? 'I' : 'M';
    unsigned char order_marker1 = order_marker0; // "II" or "MM"

    const unsigned char *payload = data + 3;
    size_t payload_len = size - 3;

    // Apple MakerNote content: starts with "Apple iOS\0\0\0" (12 bytes),
    // then byte-order marker (bytes [12..13]), version/short at [14..15]
    // (we place tcount here so exif_get_short(buf+ofs+14) reads it), then
    // raw fuzz entry bytes.
    static const unsigned char apple_hdr[12] = {
        'A','p','p','l','e',' ','i','O','S','\0','\0','\0'
    };

    // MakerNote blob layout (as seen by exif_mnote_data_apple_load with
    // d->offset == 0, ofs == 6):
    //   [0..11]   apple_hdr
    //   [12..13]  byte order marker
    //   [14..15]  tag count (short)
    //   [16..]    entry bytes (fuzzer-owned)
    size_t mn_fixed = 16;
    size_t mn_size = mn_fixed + payload_len;
    if (mn_size > 60000) mn_size = 60000; // keep within APP1 budget
    unsigned char *mn = (unsigned char *)malloc(mn_size);
    if (!mn) return 0;
    memcpy(mn, apple_hdr, 12);
    mn[12] = order_marker0;
    mn[13] = order_marker1;
    put16le(mn + 14, mn_tcount);
    size_t copy = mn_size - mn_fixed;
    if (copy > payload_len) copy = payload_len;
    memcpy(mn + 16, payload, copy);
    // zero any tail
    if (mn_fixed + copy < mn_size)
        memset(mn + mn_fixed + copy, 0, mn_size - (mn_fixed + copy));

    // Build container: "Exif\0\0" + TIFF(II*\0, IFD0 @ 8) + one IFD0 entry
    // tag=0x927C format=UNDEFINED(7) count=mn_size valueoffset=->MakerNote.
    //
    // TIFF layout (offsets relative to TIFF start = after "Exif\0\0"):
    //   0: "II"
    //   2: 0x002a
    //   4: IFD0 offset = 8
    //   8: entry count = 1 (2 bytes)
    //  10: entry (12 bytes): tag(2) fmt(2) count(4) valueoffset(4)
    //  22: next-IFD offset = 0 (4 bytes)
    //  26: MakerNote data
    const size_t tiff_pre = 26;
    const size_t exif_hdr = 6;
    size_t total = exif_hdr + tiff_pre + mn_size;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) { free(mn); return 0; }

    memcpy(buf, "Exif\0\0", 6);
    unsigned char *t = buf + exif_hdr;
    t[0] = 'I'; t[1] = 'I';
    put16le(t + 2, 0x002a);
    put32le(t + 4, 8);            // IFD0 at offset 8
    put16le(t + 8, 1);           // one entry
    // entry at t+10
    put16le(t + 10, 0x927C);     // EXIF_TAG_MAKER_NOTE
    put16le(t + 12, 7);          // UNDEFINED
    put32le(t + 14, (uint32_t)mn_size); // components
    put32le(t + 18, (uint32_t)tiff_pre); // value offset -> MakerNote (rel TIFF)
    put32le(t + 22, 0);          // no next IFD
    memcpy(t + tiff_pre, mn, mn_size);

    free(mn);

    // Route A: direct public entry.
    ExifData *image = exif_data_new_from_data(buf, (unsigned int)total);
    unsigned int cA = 0;
    int hadA = 0;
    if (image) {
        ExifMnoteData *mn1 = exif_data_get_mnote_data(image);
        if (mn1) { hadA = 1; cA = (unsigned int)exif_mnote_data_count(mn1); }
        exif_data_unref(image);
    }

    // Route B: NEW ROUTE — loader streaming entry point parses the SAME buffer.
    ExifLoader *loader = exif_loader_new();
    unsigned int cB = 0;
    int hadB = 0;
    if (loader) {
        exif_loader_write(loader, buf, (unsigned int)total);
        ExifData *image2 = exif_loader_get_data(loader);
        if (image2) {
            ExifMnoteData *mn2 = exif_data_get_mnote_data(image2);
            if (mn2) { hadB = 1; cB = (unsigned int)exif_mnote_data_count(mn2); }
            exif_data_unref(image2);
        }
        exif_loader_unref(loader);
    }

    // Metamorphic oracle: both public parsers were handed identical bytes;
    // the derived Apple MakerNote tag count must match.
    if (hadA && hadB && cA != cB) {
        fprintf(stderr,
            "[oracle:apple-mnote-count-disagree] direct=%u loader=%u\n",
            cA, cB);
        std::abort();
    }

    free(buf);
    return 0;
}