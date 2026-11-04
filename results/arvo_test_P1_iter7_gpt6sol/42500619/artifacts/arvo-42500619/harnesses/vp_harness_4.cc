#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstring>
#include <vector>

static void put16(std::vector<unsigned char>& b, size_t at, unsigned int v) {
    b[at] = static_cast<unsigned char>(v);
    b[at + 1] = static_cast<unsigned char>(v >> 8);
}

static void put32(std::vector<unsigned char>& b, size_t at, unsigned int v) {
    for (unsigned int i = 0; i < 4; ++i)
        b[at + i] = static_cast<unsigned char>(v >> (8 * i));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Construct a separate, valid EXIF container whose MakerNote selects the
    // Olympus v1 loader. Preserve the count and directory bytes from the input.
    if (size >= 34 && size <= 8192) {
        const size_t note_size = 10 + size - 20;
        std::vector<unsigned char> exif(70 + note_size, 0);

        std::memcpy(exif.data(), "Exif\0\0II", 8);
        put16(exif, 8, 42);
        put32(exif, 10, 8);                 // IFD0, relative to TIFF start

        put16(exif, 14, 2);                // IFD0: Make and ExifIFDPointer
        put16(exif, 16, 0x010f);           // Make
        put16(exif, 18, 2);                // ASCII
        put32(exif, 20, 8);
        put32(exif, 24, 56);               // "OLYMPUS\0"

        put16(exif, 28, 0x8769);           // ExifIFDPointer
        put16(exif, 30, 4);                // LONG
        put32(exif, 32, 1);
        put32(exif, 36, 38);

        put16(exif, 44, 1);                // EXIF IFD: one entry
        put16(exif, 46, 0x927c);           // MakerNote
        put16(exif, 48, 7);                // UNDEFINED
        put32(exif, 50, static_cast<unsigned int>(note_size));
        put32(exif, 54, 64);               // MakerNote at absolute byte 70

        std::memcpy(exif.data() + 62, "OLYMPUS\0", 8);
        std::memcpy(exif.data() + 70, "OLYMP\0", 6);
        exif[76] = 1;                      // Olympus v1, Intel byte order
        exif[77] = 0;
        exif[78] = data[10];               // Unrestricted directory count
        exif[79] = data[11];
        std::memcpy(exif.data() + 80, data + 20, size - 20);

        ExifData *olympus = exif_data_new_from_data(
            exif.data(), static_cast<unsigned int>(exif.size()));
        if (olympus) {
            ExifMnoteData *note = exif_data_get_mnote_data(olympus);
            if (note) {
                int count = exif_mnote_data_count(note);
                for (int i = 0; i < count && i < 16; ++i) {
                    char value[256];
                    exif_mnote_data_get_value(note, i, value, sizeof(value));
                }
            }
            exif_data_fix(olympus);
            exif_data_unref(olympus);
        }
    }

    // Keep the recorded PoC's direct bytes-to-API mapping unchanged.
    ExifData *original = exif_data_new_from_data(data, size);
    if (original)
        exif_data_unref(original);
    return 0;
}