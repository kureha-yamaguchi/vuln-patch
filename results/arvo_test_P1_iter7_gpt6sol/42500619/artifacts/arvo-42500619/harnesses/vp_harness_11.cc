#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <vector>

static void put16(std::vector<unsigned char> &out, uint16_t value) {
    out.push_back(static_cast<unsigned char>(value));
    out.push_back(static_cast<unsigned char>(value >> 8));
}

static void put32(std::vector<unsigned char> &out, uint32_t value) {
    put16(out, static_cast<uint16_t>(value));
    put16(out, static_cast<uint16_t>(value >> 16));
}

static uint16_t read16(const uint8_t *p) {
    return static_cast<uint16_t>(p[0]) |
           static_cast<uint16_t>(p[1]) << 8;
}

static uint32_t read32(const uint8_t *p) {
    return static_cast<uint32_t>(read16(p)) |
           static_cast<uint32_t>(read16(p + 2)) << 16;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 32 || size > 60000)
        return 0;

    // TIFF offsets below are relative to the byte immediately after Exif\0\0.
    // Keep the Canon directory's count, entry fields, and trailing bytes
    // controlled by the input, including out-of-range values.
    std::vector<unsigned char> note;
    note.reserve(size - 18);
    put16(note, read16(data + 14));       // Canon tag count
    put16(note, read16(data + 16));       // tag
    put16(note, read16(data + 22));       // format
    put32(note, read32(data + 24));       // components
    put32(note, read32(data + 28));       // referenced value offset
    note.insert(note.end(), data + 32, data + size);

    std::vector<unsigned char> exif;
    exif.reserve(68 + note.size());
    exif.insert(exif.end(), {'E', 'x', 'i', 'f', 0, 0, 'I', 'I'});
    put16(exif, 42);
    put32(exif, 8);                       // IFD0

    put16(exif, 2);                       // IFD0 entry count
    put16(exif, 0x010f);                  // Make
    put16(exif, 2);                       // ASCII
    put32(exif, 6);
    put32(exif, 38);                      // "Canon\0"
    put16(exif, 0x8769);                  // Exif IFD pointer
    put16(exif, 4);                       // LONG
    put32(exif, 1);
    put32(exif, 44);
    put32(exif, 0);                       // no next IFD
    exif.insert(exif.end(), {'C', 'a', 'n', 'o', 'n', 0});

    put16(exif, 1);                       // Exif IFD entry count
    put16(exif, 0x927c);                  // MakerNote
    put16(exif, 7);                       // UNDEFINED
    put32(exif, static_cast<uint32_t>(note.size()));
    put32(exif, 62);                      // MakerNote begins here
    put32(exif, 0);
    exif.insert(exif.end(), note.begin(), note.end());

    // Exercise Canon MakerNote loading before replaying the bare-EXIF seed,
    // which may crash in the already-observed Apple path.
    ExifData *canon = exif_data_new_from_data(
        exif.data(), static_cast<unsigned int>(exif.size()));
    if (canon) {
        if (exif_data_get_entry(canon, EXIF_TAG_MAKER_NOTE)) {
            ExifMnoteData *mnote = exif_data_get_mnote_data(canon);
            if (mnote)
                (void)exif_mnote_data_count(mnote);
        }
        exif_data_unref(canon);
    }

    ExifData *original =
        exif_data_new_from_data(data, static_cast<unsigned int>(size));
    if (original)
        exif_data_unref(original);

    return 0;
}