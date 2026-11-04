#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// Little-endian 16/32 writers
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

// Exercise the loaded maker note's value stringification path, which reaches
// mnote_olympus_entry_get_value for Nikon/Olympus entries. This drives
// exif_get_short(entry->data + 2, ...) under only a CC(components) guard.
static void drive_mnote(ExifData *image) {
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (!mn) return;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
        char buf[64];
        // This dispatches to the vendor entry value getter
        // (mnote_olympus_entry_get_value for the Olympus/Nikon dialect).
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        // Also exercise the descriptive accessors on the same loaded state.
        exif_mnote_data_get_name(mn, i);
        exif_mnote_data_get_title(mn, i);
        exif_mnote_data_get_description(mn, i);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;

    // Carve controlling fields for the Nikon ISO entry from fuzz bytes.
    // These control whether the entry's data buffer is shorter than
    // offset+2+sizeof(short), which is the H5 over-read assumption.
    unsigned nikon_format     = ((unsigned)data[0] | ((unsigned)data[1] << 8)); // entry format
    unsigned nikon_components = ((unsigned)data[2] | ((unsigned)data[3] << 8)); // entry components
    unsigned nikon_tag        = ((unsigned)data[4] | ((unsigned)data[5] << 8)); // entry tag
    unsigned extra_tag        = ((unsigned)data[6] | ((unsigned)data[7] << 8)); // second entry tag

    // The remaining bytes become the raw payload region spliced into the
    // maker-note value area, so the fuzzer owns the data buffer contents/length.
    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    // ---- Build an EXIF container with an OLD-format Nikon maker note. ----
    // The olympus identifier recognizes a bare TIFF IFD maker note (Nikon v1
    // style) when the signature heuristics match; we hand it a maker-note blob
    // that is just an IFD, which the olympus loader parses as Nikon entries.
    //
    // Layout:
    //   "Exif\0\0"            (6)  EXIF marker header (ExifHeader)
    //   TIFF header           (8)  "II" 0x2a offset=8
    //   IFD0:
    //      count=1            (2)
    //      entry MakerNote    (12)
    //      next-IFD off       (4)  = 0
    //   MakerNote value blob       <- parsed by olympus/nikon loader as an IFD

    // Construct the maker-note (MN) body as a plain TIFF IFD with 2 entries:
    // one Nikon ISO entry (tag chosen by fuzzer, typically 0x0002) plus a
    // second fuzzer-controlled entry. The ISO entry declares SHORT/components=2
    // but points its data into a region shorter than offset+2+2 when the
    // fuzzer steers components/format, triggering the over-read in the getter.

    unsigned char mn[512];
    memset(mn, 0, sizeof(mn));
    size_t mn_len = 0;

    // Maker note is itself a mini-TIFF (Nikon old-style has no "Nikon" prefix).
    // olympus identify treats a bare IFD as Nikon type.
    // MN TIFF header
    mn[0] = 'I'; mn[1] = 'I';
    put16(mn + 2, 0x002a);
    put32(mn + 4, 8);            // IFD0 at offset 8 within MN
    // IFD count
    unsigned mn_entries = 2;
    put16(mn + 8, mn_entries);
    size_t e = 10;
    // Entry 1: Nikon ISO (tag 0x0002) — the H5 site.
    put16(mn + e + 0, nikon_tag ? nikon_tag : 0x0002);  // tag
    put16(mn + e + 2, nikon_format ? nikon_format : 3);  // format (3 = SHORT)
    put32(mn + e + 4, nikon_components ? nikon_components : 2); // components
    // Inline value: 4 bytes. For a SHORT w/ components=2 this is 4 bytes inline,
    // so entry->data ends up small; the getter reads entry->data+2 (ok) but the
    // fuzzer can steer components/format to make entry->size < 4.
    put32(mn + e + 8, 0x00000000);
    e += 12;
    // Entry 2: fuzzer-controlled tag, pointing its value offset into the payload
    // region so dsize/dofs are attacker-influenced.
    put16(mn + e + 0, extra_tag ? extra_tag : 0x0001); // tag
    put16(mn + e + 2, 3);                               // SHORT
    put32(mn + e + 4, 1);                               // components
    put32(mn + e + 8, 0x00000000);
    e += 12;
    // next IFD offset = 0
    put32(mn + e, 0);
    e += 4;
    mn_len = e;

    // Splice some fuzz payload after the IFD so value offsets can point at it.
    {
        size_t avail = sizeof(mn) - mn_len;
        size_t n = payload_len < avail ? payload_len : avail;
        memcpy(mn + mn_len, payload, n);
        mn_len += n;
    }

    // ---- Assemble the full EXIF buffer ----
    unsigned char *buf = (unsigned char *)malloc(1024 + mn_len);
    if (!buf) return 0;
    size_t off = 0;

    // EXIF marker header
    memcpy(buf + off, "Exif\0\0", 6);
    off += 6;

    size_t tiff_base = off; // byte offsets inside maker note / long values are
                            // relative to this TIFF header start.

    // TIFF header
    buf[off + 0] = 'I'; buf[off + 1] = 'I';
    put16(buf + off + 2, 0x002a);
    put32(buf + off + 4, 8);        // IFD0 at offset 8 from TIFF base
    off += 8;

    // IFD0 with a single MakerNote entry.
    put16(buf + off, 1);            // 1 entry
    off += 2;

    // Where the maker note value will live (after IFD + next-ptr).
    // IFD entry is 12 bytes, plus 4-byte next-IFD ptr.
    size_t mn_value_file_off = off + 12 + 4;             // absolute in buf
    unsigned mn_value_tiff_off =
        (unsigned)(mn_value_file_off - tiff_base);       // relative to TIFF base

    // MakerNote entry: tag 0x927c, format UNDEFINED (7), count = mn_len,
    // value offset = mn_value_tiff_off.
    put16(buf + off + 0, 0x927c);          // EXIF_TAG_MAKER_NOTE
    put16(buf + off + 2, 7);               // UNDEFINED
    put32(buf + off + 4, (unsigned)mn_len);
    put32(buf + off + 8, mn_value_tiff_off);
    off += 12;

    // next IFD = 0
    put32(buf + off, 0);
    off += 4;

    // Maker note value bytes.
    memcpy(buf + off, mn, mn_len);
    off += mn_len;

    unsigned int total = (unsigned int)off;

    // ---- Parse and drive the value stringification route (H5). ----
    ExifData *image = NULL;
    try {
        image = exif_data_new_from_data(buf, total);
    } catch (...) {
        free(buf);
        return 0;
    }

    if (image) {
        try {
            // Route into mnote_olympus_entry_get_value via the vendor dispatch.
            drive_mnote(image);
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