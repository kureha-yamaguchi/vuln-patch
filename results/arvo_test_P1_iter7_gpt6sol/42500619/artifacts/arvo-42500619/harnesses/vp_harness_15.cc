#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstring>
#include <vector>

static void put16(std::vector<unsigned char>& out, size_t at, unsigned int value) {
    out[at] = static_cast<unsigned char>(value);
    out[at + 1] = static_cast<unsigned char>(value >> 8);
}

static void put32(std::vector<unsigned char>& out, size_t at, unsigned int value) {
    for (unsigned int i = 0; i < 4; ++i)
        out[at + i] = static_cast<unsigned char>(value >> (8 * i));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 34 || size > 8192)
        return 0;

    // Construct an EXIF container with an Olympus v1 MakerNote. The PoC's
    // bytes at 14-15 give the note's directory count; bytes from 22 onward
    // supply its directory entries, value offsets, and trailing payload.
    const size_t note_size = size - 12;
    std::vector<unsigned char> exif(86 + note_size, 0);

    std::memcpy(exif.data(), "Exif\0\0II", 8);
    put16(exif, 8, 42);
    put32(exif, 10, 8);  // IFD0, relative to the TIFF header.

    put16(exif, 14, 2);
    put16(exif, 16, 0x010f);  // Make.
    put16(exif, 18, 2);       // ASCII.
    put32(exif, 20, 8);
    put32(exif, 24, 72);
    put16(exif, 28, 0x8769);  // EXIF IFD pointer.
    put16(exif, 30, 4);       // LONG.
    put32(exif, 32, 1);
    put32(exif, 36, 48);

    put16(exif, 54, 1);
    put16(exif, 56, 0x927c);  // MakerNote.
    put16(exif, 58, 7);       // UNDEFINED.
    put32(exif, 60, static_cast<unsigned int>(note_size));
    put32(exif, 64, 80);

    std::memcpy(exif.data() + 78, "OLYMPUS", 7);
    exif[85] = 0;

    std::memcpy(exif.data() + 86, "OLYMP\0", 6);
    exif[92] = 1;  // Olympus v1, Intel byte order.
    exif[93] = 0;
    std::memcpy(exif.data() + 94, data + 14, 2);
    std::memcpy(exif.data() + 96, data + 22, size - 22);

    ExifData *olympus =
        exif_data_new_from_data(exif.data(), static_cast<unsigned int>(exif.size()));
    if (olympus) {
        // Check that the constructed entry was parsed, then exercise the
        // MakerNote produced from that entry before parsing the original seed.
        if (exif_data_get_entry(olympus, EXIF_TAG_MAKER_NOTE)) {
            ExifMnoteData *note = exif_data_get_mnote_data(olympus);
            if (note) {
                int count = exif_mnote_data_count(note);
                for (int i = 0; i < count && i < 4; ++i) {
                    char value[256];
                    exif_mnote_data_get_value(note, i, value, sizeof(value));
                }
            }
        }
        exif_data_unref(olympus);
    }

    // Preserve the reference harness's unmodified bytes-to-API mapping.
    ExifData *original =
        exif_data_new_from_data(data, static_cast<unsigned int>(size));
    if (original)
        exif_data_unref(original);

    return 0;
}