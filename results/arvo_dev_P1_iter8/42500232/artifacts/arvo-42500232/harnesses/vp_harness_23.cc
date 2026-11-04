#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// H1: exif_mnote_data_apple_load per-entry data copy over-read.
// Route: build an Apple iOS maker note whose tcount passes the
// 6+16+tcount*6+4 bound but whose per-entry format/components/offset
// produce a huge dsize or out-of-range dofs, then drive it through the
// STREAMING loader entry point (exif_loader_write / exif_loader_get_data)
// instead of exif_data_new_from_data, so this is a distinct public route.

static void put16le(std::vector<uint8_t> &v, size_t off, uint16_t x) {
    v[off]   = (uint8_t)(x & 0xff);
    v[off+1] = (uint8_t)((x >> 8) & 0xff);
}
static void put32le(std::vector<uint8_t> &v, size_t off, uint32_t x) {
    v[off]   = (uint8_t)(x & 0xff);
    v[off+1] = (uint8_t)((x >> 8) & 0xff);
    v[off+2] = (uint8_t)((x >> 16) & 0xff);
    v[off+3] = (uint8_t)((x >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve a few controlling fields from the front of the fuzz input.
    // The fuzzer owns tcount and the first entry's format/components/offset;
    // everything else is the fixed container that steers the library into
    // the Apple maker-note branch.
    if (size < 8) return 0;

    uint16_t tcount = (uint16_t)(data[0] | (data[1] << 8));
    uint16_t e_fmt  = (uint16_t)(data[2] | (data[3] << 8));
    uint32_t e_comp = (uint32_t)(data[4] | (data[5] << 8));
    uint8_t  e_boff = data[6];     // low byte of per-entry long data offset
    uint8_t  nentry_fill = data[7];

    // Keep tcount modest so the tcount*6 bound can actually be satisfied,
    // but leave it fuzzer-controlled (the overflow we want is on the data
    // copy, not the header short).
    unsigned tc = (tcount % 8) + 1;

    // --- Build the EXIF blob ---
    // Layout after "Exif\0\0":
    //   TIFF header (II*\0, IFD0 offset = 8)
    //   IFD0: 1 entry = MakerNote (0x927c), type UNDEFINED(7), count = mnlen,
    //         value offset -> start of MakerNote bytes
    //   next-IFD = 0
    //   MakerNote bytes: "Apple iOS\0\0\0" (12 bytes), then II/MM at +12,
    //         tcount at +14, then entries (12 bytes each), then padding.
    //
    // d->offset (offset_mnote) becomes the MakerNote value's offset relative
    // to the TIFF header. In apple_load, ofs = d->offset + 6, and entry
    // long offsets are computed as dofs = d->offset + exif_get_long(...).

    std::vector<uint8_t> tiff;
    // TIFF header (8 bytes)
    tiff.resize(8, 0);
    tiff[0] = 'I'; tiff[1] = 'I'; tiff[2] = 0x2a; tiff[3] = 0x00;
    put32le(tiff, 4, 8);  // IFD0 at offset 8

    // IFD0: count(2) + 1 entry(12) + next(4)
    size_t ifd0_off = tiff.size();
    tiff.resize(ifd0_off + 2 + 12 + 4, 0);
    put16le(tiff, ifd0_off, 1);  // one directory entry

    // MakerNote bytes start right after IFD0.
    size_t mn_off = tiff.size();  // relative to start of TIFF (== d->offset)

    // Build the MakerNote payload.
    std::vector<uint8_t> mn;
    const char *sig = "Apple iOS";
    for (int i = 0; sig[i]; ++i) mn.push_back((uint8_t)sig[i]);
    mn.push_back(0); mn.push_back(0); mn.push_back(0); // pad to 12 bytes

    // bytes 12..13: byte order marker
    mn.push_back('I'); mn.push_back('I');
    // bytes 14..15: tcount (intel)
    mn.push_back((uint8_t)(tc & 0xff));
    mn.push_back((uint8_t)((tc >> 8) & 0xff));

    // Then tc entries of 12 bytes each. The library reads entries at
    // ofs(=d->offset+6+16) ... but apple reads buf+ofs where buf is the
    // full MakerNote-containing buffer (d, ds from interpret_maker_note),
    // and d->offset is offset_mnote. We just lay entries contiguously;
    // the fuzzer-controlled fields drive dsize/dofs.
    for (unsigned i = 0; i < tc; ++i) {
        size_t base = mn.size();
        mn.resize(base + 12, 0);
        // tag
        mn[base + 0] = (uint8_t)(i & 0xff);
        mn[base + 1] = (uint8_t)nentry_fill;
        if (i == 0) {
            // format: fuzzer-controlled (drives exif_format_get_size)
            mn[base + 2] = (uint8_t)(e_fmt & 0xff);
            mn[base + 3] = (uint8_t)((e_fmt >> 8) & 0xff);
            // components: fuzzer-controlled (drives dsize via multiply)
            put32le(mn, base + 4, e_comp);
            // long data offset: fuzzer-controlled low byte, rest zero,
            // so dofs = d->offset + e_boff -> likely out of range read.
            put32le(mn, base + 8, (uint32_t)e_boff);
        } else {
            // Benign-ish follow-on entries, still fuzzable via fill.
            mn[base + 2] = 1; mn[base + 3] = 0; // BYTE
            put32le(mn, base + 4, (uint32_t)(nentry_fill & 0x3));
            put32le(mn, base + 8, 0);
        }
    }
    // A little trailing padding so the header shorts are safely in-bounds,
    // forcing the fault (if any) into the per-entry data copy region.
    for (int i = 0; i < 8; ++i) mn.push_back(0);

    unsigned mnlen = (unsigned)mn.size();

    // Fill IFD0 entry (MakerNote).
    put16le(tiff, ifd0_off + 2 + 0, 0x927c);      // tag MakerNote
    put16le(tiff, ifd0_off + 2 + 2, 7);           // type UNDEFINED
    put32le(tiff, ifd0_off + 2 + 4, mnlen);       // count = payload length
    put32le(tiff, ifd0_off + 2 + 8, (uint32_t)mn_off); // value offset
    // next-IFD offset already 0.

    // Append MakerNote payload to the TIFF buffer.
    tiff.insert(tiff.end(), mn.begin(), mn.end());

    // Prepend the EXIF header.
    std::vector<uint8_t> blob;
    const uint8_t exif_hdr[6] = {'E','x','i','f',0,0};
    blob.insert(blob.end(), exif_hdr, exif_hdr + 6);
    blob.insert(blob.end(), tiff.begin(), tiff.end());

    // Mix any remaining fuzz bytes into the tail so mutation can reach
    // the entry/offset bytes and the data-copy source region.
    if (size > 8) {
        size_t extra = size - 8;
        // Overwrite part of the MakerNote entry/data area if room allows.
        size_t region_start = 6 + mn_off;   // where MakerNote begins in blob
        for (size_t i = 0; i < extra && (region_start + 12 + i) < blob.size(); ++i) {
            // leave the 12-byte signature+order+tcount header intact
            blob[region_start + 12 + i] ^= data[8 + i];
        }
    }

    // --- Route A (NEW): drive through the streaming loader. ---
    // exif_loader_write / exif_loader_get_data is a distinct public entry
    // point into exif_data_load_data -> interpret_maker_note -> apple load.
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            // Feed the whole blob at once; the loader's state machine
            // recognises the "Exif" magic and hands bytes to load_data.
            exif_loader_write(loader, blob.data(), (unsigned)blob.size());
            ExifData *ed = exif_loader_get_data(loader);
            if (ed) {
                // Exercise maker-note value extraction on this loaded state.
                ExifMnoteData *mn2 = exif_data_get_mnote_data(ed);
                if (mn2) {
                    int num = exif_mnote_data_count(mn2);
                    for (int i = 0; i < num; ++i) {
                        char vb[256];
                        exif_mnote_data_get_value(mn2, i, vb, sizeof(vb));
                    }
                }
                exif_data_unref(ed);
            }
            exif_loader_unref(loader);
        }
    }

    return 0;
}