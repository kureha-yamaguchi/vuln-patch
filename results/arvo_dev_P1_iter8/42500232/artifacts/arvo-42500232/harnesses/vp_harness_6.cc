#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// Build an EXIF container in-harness: "Exif\0\0" + TIFF header + IFD0.
// The fuzzer owns the IFD0 entry fields (tag/format/count/value-offset) and
// the IFD0 offset, which drive exif_data_load_data_content's per-entry offset
// arithmetic (the H4 route: standard IFD content parsing walked past ds).
//
// Layout we emit:
//   [0..5]   "Exif\0\0"
//   [6..7]   "II"  (byte order, Intel)
//   [8..9]   0x2a 0x00  (TIFF magic, fixed)
//   [10..13] IFD0 offset (4 bytes, fuzzer-controlled low byte)
//   then raw fuzz payload appended, which becomes the IFD area; the fuzzer
//   controls entry counts, tags, formats, components and value offsets there.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a few control bytes.
    if (size < 8) return 0;

    // Carve control fields from the first bytes.
    // ifd0_off_lo controls the IFD0 offset (relative to TIFF start at d+6).
    const unsigned char ifd0_off_lo = data[0];
    const unsigned char opt_sel     = data[1];

    // The remainder is the payload spliced in as the TIFF body after the
    // fixed header. Giving the fuzzer the whole range here lets it shape the
    // IFD entry count, each entry's tag/format/count and the 4-byte value
    // offset that exif_data_load_data_entry/content trust against ds.
    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    // Assemble container: 6 (Exif) + 8 (TIFF hdr) + payload
    const size_t header_fixed = 6 + 8;
    size_t total = header_fixed + payload_len;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return 0;

    // "Exif\0\0"
    buf[0] = 'E'; buf[1] = 'x'; buf[2] = 'i'; buf[3] = 'f';
    buf[4] = 0x00; buf[5] = 0x00;

    // TIFF header (starts at buf+6).
    buf[6] = 'I'; buf[7] = 'I';          // Intel byte order
    buf[8] = 0x2a; buf[9] = 0x00;        // magic 0x002a
    // IFD0 offset (4 bytes, little-endian). Low byte fuzzer-controlled so the
    // content walk can be aimed near/past the buffer end; high bytes small so
    // we still usually clear the outer bounds check and reach the IFD walk.
    buf[10] = ifd0_off_lo;
    buf[11] = 0x00;
    buf[12] = 0x00;
    buf[13] = 0x00;

    // Splice the fuzz payload as the TIFF body (the IFD area).
    if (payload_len) memcpy(buf + header_fixed, payload, payload_len);

    ExifData *image = NULL;
    try {
        // NEW ROUTE: exercise an option path not touched by other harnesses
        // before the anchored parse, so on the fixed build this whole harness
        // runs and the fuzzer explores IFD content parsing with options set.
        ExifData *cfg = exif_data_new();
        if (cfg) {
            // Drive different option combinations from a fuzz byte.
            if (opt_sel & 0x01)
                exif_data_set_option(cfg, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
            if (opt_sel & 0x02)
                exif_data_set_option(cfg, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
            if (opt_sel & 0x04)
                exif_data_set_option(cfg, EXIF_DATA_OPTION_DONT_CHANGE_MAKER_NOTE);
            // Feed the same constructed container through the option-configured
            // parser, reaching exif_data_load_data -> exif_data_load_data_content.
            exif_data_load_data(cfg, buf, (unsigned int)total);
            exif_data_unref(cfg);
        }

        // Anchor: the standard public entry point. This performs the full IFD0
        // content walk (exif_data_load_data_content) over the fuzzer-shaped
        // entries, the H4 site.
        image = exif_data_new_from_data(buf, (unsigned int)total);
    } catch (...) {
        free(buf);
        if (image) exif_data_unref(image);
        return 0;
    }

    if (image) {
        try {
            // Touch parsed state so entry/value readers run over whatever the
            // IFD walk produced.
            exif_data_fix(image);
        } catch (...) {
            exif_data_unref(image);
            free(buf);
            return 0;
        }
        exif_data_unref(image);
    }

    free(buf);
    return 0;
}