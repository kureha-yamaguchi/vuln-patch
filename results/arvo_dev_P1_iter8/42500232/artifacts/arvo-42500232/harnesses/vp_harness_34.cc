#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>

// Oracle: exif_array_set_byte_order must be a pure byte-order transform.
// Converting A->B then B->A must round-trip to the original bytes for any
// correct implementation (for a format whose element size divides the buffer).
static void oracle_byte_order_roundtrip(const uint8_t *data, size_t size) {
    if (size < 8) return;
    // Build a small array of SHORT (2 bytes each) elements.
    unsigned int n = (unsigned int)(size / 2);
    if (n == 0) return;
    if (n > 256) n = 256;
    unsigned int nbytes = n * 2;

    unsigned char *orig = (unsigned char *)malloc(nbytes);
    unsigned char *work = (unsigned char *)malloc(nbytes);
    if (!orig || !work) { free(orig); free(work); return; }

    memcpy(orig, data, nbytes);
    memcpy(work, data, nbytes);

    // Intel -> Motorola -> Intel on a SHORT array.
    exif_array_set_byte_order(EXIF_FORMAT_SHORT, work, n,
                              EXIF_BYTE_ORDER_INTEL, EXIF_BYTE_ORDER_MOTOROLA);
    exif_array_set_byte_order(EXIF_FORMAT_SHORT, work, n,
                              EXIF_BYTE_ORDER_MOTOROLA, EXIF_BYTE_ORDER_INTEL);

    if (memcmp(work, orig, nbytes) != 0) {
        fprintf(stderr,
                "[oracle:byteorder_roundtrip] SHORT array II->MM->II not identity\n");
        std::abort();
    }

    free(orig);
    free(work);
}

static void u16le(unsigned char *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void u32le(unsigned char *p, uint32_t v) {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // First: the metamorphic oracle on the raw bytes (never crashes on correct impl).
    oracle_byte_order_roundtrip(data, size);

    // --- New route: build a TIFF/Exif container whose IFD0 entry fields are
    // fully controlled by the fuzz input, then drive it through the STREAMING
    // loader (exif_loader_write + exif_loader_get_data) rather than
    // exif_data_new_from_data. This reaches exif_data_load_data ->
    // exif_data_load_data_content for standard IFD content parsing, with the
    // entry's tag/format/count/offset carved from the fuzz bytes.

    if (size < 12) return 0;

    // Carve controlling fields for one IFD0 entry from the fuzz bytes.
    uint16_t ifd0_off   = (uint16_t)((data[0] << 8) | data[1]);   // IFD0 offset field (unused for content shape mostly)
    uint16_t ent_count  = (uint16_t)((data[2] << 8) | data[3]);   // number of entries declared in IFD0
    uint16_t ent_tag    = (uint16_t)((data[4] << 8) | data[5]);
    uint16_t ent_format = (uint16_t)((data[6] << 8) | data[7]);
    uint32_t ent_count32= (uint32_t)((data[8] << 24) | (data[9] << 16) | (data[10] << 8) | data[11]);
    const uint8_t *payload = data + 12;
    size_t payload_len = size - 12;

    // Build the Exif/TIFF structure (little-endian / "II").
    // Header: "Exif\0\0" + TIFF header "II*\0" + IFD0 offset (8).
    // Then at offset 8 (from TIFF start) the IFD0: entry_count, then entries.
    // We give one entry with fuzzer-controlled tag/format/count and a value
    // offset pointing wherever the fuzzer's value_off field says.

    // value offset field for the entry (fuzzer controlled, drives content reader)
    uint32_t value_off = 0;
    if (payload_len >= 4) {
        value_off = (uint32_t)((payload[0] << 24) | (payload[1] << 16) |
                               (payload[2] << 8) | payload[3]);
    }

    // Compose the buffer.
    // Layout (offsets relative to start of our buffer):
    //   [0..5]   "Exif\0\0"
    //   [6..9]   "II*\0"      (TIFF header byte order + magic)
    //   [10..13] IFD0 offset within TIFF (we point at 8 normally)
    //   [14..]   IFD0 directory
    const size_t header_len = 6 + 8; // Exif header + TIFF header(4) + ifd0 offset(4)
    const size_t ifd0_dir_off = 8;   // relative to TIFF start (i.e. absolute 6+8 = 14)

    // One entry = 12 bytes; plus count(2) + next-ifd-offset(4).
    const size_t ifd0_size = 2 + 12 + 4;

    // Add a trailing data region made from the remaining payload so the
    // content reader has (controlled) bytes to walk when value_off points
    // into or beyond it.
    size_t trailer_len = (payload_len > 4) ? (payload_len - 4) : 0;
    if (trailer_len > 4096) trailer_len = 4096;

    size_t total = header_len + ifd0_size + trailer_len;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return 0;
    memset(buf, 0, total);

    // Exif header
    memcpy(buf, "Exif\0\0", 6);

    // TIFF header: "II" + 0x002a magic (little endian) + IFD0 offset = 8
    buf[6] = 'I'; buf[7] = 'I';
    u16le(buf + 8, 0x002a);
    // IFD0 offset within TIFF stream. Use fuzzer bits in low part but keep it
    // pointing at our directory most of the time by masking; let occasional
    // mutation push it wild (the outer parser bounds-checks offset).
    uint32_t ifd0_abs_off = (uint32_t)ifd0_dir_off;
    // Blend one fuzzed byte so the fuzzer can also probe out-of-range offsets.
    if (ifd0_off & 0x1) {
        ifd0_abs_off = ifd0_off; // let it roam (will usually be rejected -> harmless)
    }
    u32le(buf + 10, ifd0_abs_off);

    // IFD0 directory at absolute offset 14 (== TIFF-relative 8).
    unsigned char *dir = buf + header_len; // == buf + 14
    // entry count: fuzzer controlled, but we only physically have room for 1
    // entry's bytes. Declaring more entries than present drives the content
    // walker past the directory region -> exercises bounds in
    // exif_data_load_data_content / exif_data_load_data_entry.
    u16le(dir + 0, ent_count);

    // Entry 0: tag(2) format(2) count(4) value/offset(4)
    unsigned char *ent = dir + 2;
    u16le(ent + 0, ent_tag);
    u16le(ent + 2, ent_format);
    u32le(ent + 4, ent_count32);
    u32le(ent + 8, value_off);

    // next IFD offset (set 0 to stop, or fuzz-derived to chain)
    u32le(dir + 2 + 12, 0);

    // Trailer: remaining payload bytes as the value data region.
    if (trailer_len) {
        memcpy(buf + header_len + ifd0_size, payload + 4, trailer_len);
    }

    // --- Drive through the STREAMING loader (new entry point for this set). ---
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        // Feed in chunks so the loader's state machine is exercised.
        size_t fed = 0;
        while (fed < total) {
            size_t chunk = total - fed;
            if (chunk > 64) chunk = 64;
            exif_loader_write(loader, buf + fed, (unsigned int)chunk);
            fed += chunk;
        }
        ExifData *ed = exif_loader_get_data(loader);
        if (ed) {
            // Exercise the parsed content a little (content walk already done
            // inside load, but drive the public getters on a different path).
            exif_data_get_byte_order(ed);
            exif_data_unref(ed);
        }
        exif_loader_unref(loader);
    }

    free(buf);
    return 0;
}