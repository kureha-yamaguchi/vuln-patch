#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// Build an EXIF/TIFF container carrying a MakerNote tag that matches the
// Olympus/Nikon identify branch, splicing fuzz bytes into the maker-note
// body so the Nikon value-stringification path (exif_get_short(data+2))
// over-reads a short entry buffer.  Route in through the streaming loader.

static void put16le(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32le(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Carve a few controlling fields from the fuzz input.  Give libFuzzer the
    // whole range for these — they become the maker-note entry count / tag /
    // format / components / data payload that the Nikon getter trusts.
    unsigned int mn_tag    = ((unsigned int)data[0] << 8) | data[1]; // entry tag
    unsigned int mn_fmt    = data[2];                                // entry format
    unsigned int mn_comps  = ((unsigned int)data[3] << 8) | data[4]; // components
    unsigned int mn_bytes  = data[5];                                // inline data bytes
    unsigned int extra     = data[6];                                // padding knob
    (void)extra;

    // Payload bytes the fuzzer owns, spliced into the maker-note value area.
    const uint8_t *payload = data + 7;
    size_t payload_len = size - 7;

    // --- Assemble the maker-note body in the "Nikon\0" (Olympus-family)
    // dialect that exif_mnote_data_olympus_identify recognizes. ---
    //
    // Layout: "Nikon\0" magic, then a TIFF-ish IFD: byte order, 0x002a,
    // IFD0 offset, then entries.  We make one entry whose tag/format/
    // components come from the fuzz bytes so the Nikon ISO stringifier
    // reads data+2 on a buffer we deliberately keep short.

    unsigned char mn[256];
    memset(mn, 0, sizeof(mn));
    size_t mp = 0;

    // Olympus/Nikon magic "Nikon\0" (type 1 header start)
    mn[mp++] = 'N'; mn[mp++] = 'i'; mn[mp++] = 'k'; mn[mp++] = 'o';
    mn[mp++] = 'n'; mn[mp++] = 0;
    // Two padding bytes (version/flags area in the Nikon type-1 header)
    mn[mp++] = (unsigned char)(data[7 % (size)] );
    mn[mp++] = 0;

    // Embedded TIFF header inside the maker note
    size_t tiff_start = mp;
    mn[mp++] = 'I'; mn[mp++] = 'I';          // little-endian
    put16le(&mn[mp], 0x002a); mp += 2;       // magic
    put32le(&mn[mp], 8); mp += 4;            // IFD0 offset (relative to tiff_start)

    // IFD0: one entry
    unsigned int ncount = 1;
    put16le(&mn[mp], ncount); mp += 2;

    // Entry: tag(2) format(2) count(4) value/offset(4)
    // Force a Nikon ISO tag sometimes so we reach the data+2 read; otherwise
    // let the fuzzer's carved tag drive other Nikon/Olympus branches.
    unsigned int use_tag = mn_tag;
    if ((data[0] & 1) == 0) {
        use_tag = 0x0002; // MNOTE_NIKON_TAG_ISO in the Nikon dialect
    }
    put16le(&mn[mp], use_tag & 0xffff); mp += 2;
    put16le(&mn[mp], mn_fmt & 0xffff); mp += 2;      // format (fuzz-owned)
    put32le(&mn[mp], mn_comps); mp += 4;             // components (fuzz-owned)

    // Inline value area (4 bytes) — this is where a SHORT-sized entry's
    // data lives; the Nikon getter reads data+2..data+3 without checking
    // entry->size covers it.  Keep only a few bytes meaningful.
    unsigned char valarea[4];
    for (int i = 0; i < 4; i++) {
        size_t pi = (size_t)i;
        valarea[i] = (pi < payload_len) ? payload[pi] : 0;
    }
    // Truncate the written value bytes based on fuzz knob to make the entry
    // data buffer potentially shorter than the read.
    unsigned int keep = mn_bytes % 5; // 0..4 bytes actually meaningful
    for (unsigned int i = 0; i < 4; i++) {
        mn[mp + i] = (i < keep) ? valarea[i] : 0;
    }
    mp += 4;

    // Next-IFD offset (0 = none)
    put32le(&mn[mp], 0); mp += 4;

    // Splice a little more fuzz payload at the tail of the maker note so
    // offset-based reads land in attacker bytes.
    for (size_t i = 0; i < payload_len && mp < sizeof(mn); i++) {
        mn[mp++] = payload[i];
    }
    unsigned int mn_len = (unsigned int)mp;

    // --- Wrap the maker note in a standard EXIF/TIFF structure. ---
    // Header: "Exif\0\0" then TIFF (II, 0x002a, IFD0 offset=8),
    // IFD0 with one entry: MakerNote tag (0x927c), format UNDEFINED(7),
    // count = mn_len, offset pointing at the maker-note bytes.

    unsigned char out[1024];
    memset(out, 0, sizeof(out));
    size_t op = 0;

    // Exif header
    out[op++] = 'E'; out[op++] = 'x'; out[op++] = 'i'; out[op++] = 'f';
    out[op++] = 0;   out[op++] = 0;

    size_t tiff0 = op; // offsets within TIFF are relative to here
    out[op++] = 'I'; out[op++] = 'I';           // little-endian
    put16le(&out[op], 0x002a); op += 2;
    put32le(&out[op], 8); op += 4;              // IFD0 at offset 8

    // IFD0
    put16le(&out[op], 1); op += 2;              // 1 entry

    // Entry: MakerNote (0x927c), UNDEFINED(7)
    size_t mn_value_off = 0; // filled below
    put16le(&out[op], 0x927c); op += 2;         // EXIF_TAG_MAKER_NOTE
    put16le(&out[op], 7); op += 2;              // UNDEFINED
    put32le(&out[op], mn_len); op += 4;         // count
    size_t mn_off_field = op;                   // where the offset goes
    op += 4;

    // Next IFD offset
    put32le(&out[op], 0); op += 4;

    // Place the maker note right after the IFD; compute its TIFF-relative off.
    mn_value_off = op - tiff0;
    if (op + mn_len >= sizeof(out))
        return 0;
    memcpy(&out[op], mn, mn_len);
    op += mn_len;

    // Patch the MakerNote value offset (TIFF-relative).
    put32le(&out[mn_off_field], (unsigned int)mn_value_off);

    unsigned int total = (unsigned int)op;

    // --- NEW ROUTE: feed the assembled container through the streaming
    // loader (exif_loader_write chunked), then exif_loader_get_data. ---
    ExifData *image = NULL;
    try {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            // Write in two chunks to exercise the loader state machine.
            unsigned int half = total / 2;
            if (half > 0)
                exif_loader_write(loader, out, half);
            exif_loader_write(loader, out + half, total - half);
            image = exif_loader_get_data(loader);
            exif_loader_unref(loader);
        }
    } catch (...) {
        return 0;
    }

    if (!image) {
        // Fall back to the direct constructor so the recorded PoC shape
        // still exercises parsing when the loader rejects it.
        try {
            image = exif_data_new_from_data(data, size);
        } catch (...) {
            return 0;
        }
    }

    if (!image)
        return 0;

    // --- Drive value stringification over the loaded maker note. ---
    try {
        ExifMnoteData *mn_data = exif_data_get_mnote_data(image);
        if (mn_data) {
            int num = exif_mnote_data_count(mn_data);
            for (int i = 0; i < num; ++i) {
                char buf[1024];
                // This reaches mnote_olympus_entry_get_value for the
                // Nikon/Olympus dialect -> exif_get_short(data+2).
                exif_mnote_data_get_value(mn_data, i, buf, sizeof(buf));
                // Also exercise metadata getters on the same entry index.
                exif_mnote_data_get_name(mn_data, i);
                exif_mnote_data_get_title(mn_data, i);
                exif_mnote_data_get_description(mn_data, i);
            }
        }

        // Also run standard entry formatting to reach exif_entry_format_value.
        ExifContent *c0 = image->ifd[EXIF_IFD_0];
        if (c0) {
            ExifEntry *e = exif_content_get_entry(c0, EXIF_TAG_MAKER_NOTE);
            if (e) {
                char ebuf[1024];
                exif_entry_get_value(e, ebuf, sizeof(ebuf));
            }
        }
    } catch (...) {
        exif_data_unref(image);
        return 0;
    }

    try {
        exif_data_unref(image);
    } catch (...) {
        return 0;
    }

    return 0;
}