#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// Little helpers to emit integers in a chosen byte order into a vector.
static void put16(std::vector<uint8_t> &v, uint16_t x, bool motorola) {
    if (motorola) { v.push_back(x >> 8); v.push_back(x & 0xff); }
    else          { v.push_back(x & 0xff); v.push_back(x >> 8); }
}
static void put32(std::vector<uint8_t> &v, uint32_t x, bool motorola) {
    if (motorola) {
        v.push_back((x >> 24) & 0xff); v.push_back((x >> 16) & 0xff);
        v.push_back((x >> 8) & 0xff);  v.push_back(x & 0xff);
    } else {
        v.push_back(x & 0xff);        v.push_back((x >> 8) & 0xff);
        v.push_back((x >> 16) & 0xff); v.push_back((x >> 24) & 0xff);
    }
}

// Known vendor MakerNote "signatures" that identify() routines look for in the
// MakerNote tag data. The fuzzer selects which one to prepend, so the dispatch
// in interpret_maker_note() lands on a different vendor loader each time.
struct Vendor {
    const uint8_t *sig;
    unsigned int   siglen;
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;

    // --- Carve controlling fields from the fuzz bytes ---
    const bool motorola    = (data[0] & 1) != 0;      // TIFF byte order
    const uint8_t vendorsel = data[1] % 6;            // which vendor dialect
    // Declared tcount / inner-offset style bytes that the vendor loader will
    // read from the MakerNote body. Give the fuzzer the whole range; do NOT
    // clamp, so the trust-the-count / trust-the-offset assumption is violated.
    const uint16_t inner_count = (uint16_t)(data[2] | (data[3] << 8));
    const uint16_t inner_off   = (uint16_t)(data[4] | (data[5] << 8));

    // Payload = remaining bytes, spliced into the MakerNote body.
    const uint8_t *payload = data + 6;
    size_t payload_len = size - 6;
    if (payload_len > 4096) payload_len = 4096; // keep per-input work small

    // --- Vendor signatures (leading bytes identify() matches on) ---
    static const uint8_t sig_olympus[] = { 'O','L','Y','M','P','\0',0,0 };
    static const uint8_t sig_oldnik[]  = { 'N','i','k','o','n','\0',0,0 };
    static const uint8_t sig_fuji[]    = { 'F','U','J','I','F','I','L','M' };
    static const uint8_t sig_apple[]   = { 'A','p','p','l','e',' ','i','O','S',0,0,0 };
    static const uint8_t sig_pentax[]  = { 'A','O','C',0 };
    // Canon has no magic signature; it's identified heuristically, so an
    // empty signature lets the Canon branch (or Pentax general heuristics) fire.

    Vendor vendors[6] = {
        { sig_olympus, (unsigned)sizeof(sig_olympus) },
        { sig_oldnik,  (unsigned)sizeof(sig_oldnik)  },
        { sig_fuji,    (unsigned)sizeof(sig_fuji)    },
        { sig_apple,   (unsigned)sizeof(sig_apple)   },
        { sig_pentax,  (unsigned)sizeof(sig_pentax)  },
        { nullptr,     0 }, // Canon / heuristic
    };
    const Vendor &vd = vendors[vendorsel];

    // --- Build the MakerNote tag value (the (d,ds) handed to the loaders) ---
    std::vector<uint8_t> mnote;
    // Prepend the vendor signature so identify() dispatches to that loader.
    if (vd.sig) mnote.insert(mnote.end(), vd.sig, vd.sig + vd.siglen);
    // Many vendor MakerNotes embed a little TIFF/IFD here. Emit an inner tag
    // count and offset fields read directly by the loaders, straight from
    // fuzzer-controlled bytes (the assumption-violating values).
    put16(mnote, inner_count, motorola);
    put32(mnote, inner_off,   motorola);
    // Splice the fuzzer payload as the MakerNote body.
    mnote.insert(mnote.end(), payload, payload + payload_len);

    const uint32_t mnote_len = (uint32_t)mnote.size();

    // --- Build a minimal but valid EXIF/TIFF container with IFD0 ---
    // Layout:
    //   [0..5]   "Exif\0\0"
    //   [6..7]   "II" / "MM"
    //   [8..9]   0x002a
    //   [10..13] IFD0 offset (= 8 relative to TIFF base, i.e. byte 6)
    //   IFD0: count, one MakerNote entry (tag 0x927c), next-IFD=0
    //   then the MakerNote value bytes.
    std::vector<uint8_t> out;
    // EXIF header
    const char *hdr = "Exif\0\0";
    out.insert(out.end(), hdr, hdr + 6);

    const size_t tiff_base = out.size(); // offsets are relative to here
    // TIFF byte order
    if (motorola) { out.push_back('M'); out.push_back('M'); }
    else          { out.push_back('I'); out.push_back('I'); }
    put16(out, 0x002a, motorola);
    // IFD0 begins right after the 8-byte TIFF header.
    const uint32_t ifd0_off = 8;
    put32(out, ifd0_off, motorola);

    // IFD0: one entry.
    const uint16_t num_entries = 1;
    put16(out, num_entries, motorola);

    // The MakerNote value will be stored after the IFD. Compute its offset.
    // IFD0 layout: count(2) + 1 entry(12) + next-ifd(4) = 18 bytes.
    const uint32_t ifd0_entries_start = ifd0_off; // relative to tiff_base
    const uint32_t mnote_value_off =
        ifd0_entries_start + 2 /*count*/ + 12 /*entry*/ + 4 /*next ifd*/;

    // Entry: tag=0x927c (MakerNote), format=UNDEFINED(7), count=mnote_len,
    //        value-offset -> mnote_value_off.
    put16(out, 0x927c, motorola);       // tag
    put16(out, 7, motorola);            // format = EXIF_FORMAT_UNDEFINED
    put32(out, mnote_len, motorola);    // component count = byte length
    put32(out, mnote_value_off, motorola); // offset to value

    // Next IFD = 0 (no IFD1)
    put32(out, 0, motorola);

    // Pad to the MakerNote value offset (absolute = tiff_base + off).
    const size_t abs_mnote = tiff_base + mnote_value_off;
    if (out.size() < abs_mnote) out.resize(abs_mnote, 0);
    out.insert(out.end(), mnote.begin(), mnote.end());

    // --- Drive the container through the NEW route: the streaming loader ---
    // exif_loader_write / exif_loader_get_data ultimately call
    // exif_data_load_data -> interpret_maker_note, dispatching to the vendor
    // loader chosen above. This exercises exif_loader_get_data, a public entry
    // point not used to reach this region by the Apple-only PoC path.
    ExifData *image = nullptr;
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            // Feed in two chunks to exercise the loader state machine.
            size_t half = out.size() / 2;
            if (half == 0) half = out.size();
            exif_loader_write(loader, out.data(), (unsigned)half);
            if (half < out.size())
                exif_loader_write(loader, out.data() + half,
                                  (unsigned)(out.size() - half));
            image = exif_loader_get_data(loader);
            exif_loader_unref(loader);
        }
    }

    if (image) {
        // Interrogate the mnote data produced by whichever vendor loader ran,
        // reaching the per-entry value-interpretation paths (mnote_*_entry_*).
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char buf[256];
                exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
            }
        }
        exif_data_unref(image);
    }

    return 0;
}