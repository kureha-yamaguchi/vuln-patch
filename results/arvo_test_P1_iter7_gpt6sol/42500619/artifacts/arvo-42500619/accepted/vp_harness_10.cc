#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstring>
#include <vector>

static void put16(std::vector<unsigned char> &buf, size_t at,
                  unsigned int value) {
    buf[at] = static_cast<unsigned char>(value >> 8);
    buf[at + 1] = static_cast<unsigned char>(value);
}

static void put32(std::vector<unsigned char> &buf, size_t at,
                  unsigned int value) {
    buf[at] = static_cast<unsigned char>(value >> 24);
    buf[at + 1] = static_cast<unsigned char>(value >> 16);
    buf[at + 2] = static_cast<unsigned char>(value >> 8);
    buf[at + 3] = static_cast<unsigned char>(value);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Test the Motorola branch before the unchanged PoC route: the latter
    // crashes during parsing on the vulnerable build.
    if (size >= 50 && size <= 4096) {
        // The seed's Apple count is at bytes 48-49 in Intel order. Preserve
        // that full 16-bit value while encoding it for the MM MakerNote.
        const unsigned int count =
            static_cast<unsigned int>(data[48]) |
            (static_cast<unsigned int>(data[49]) << 8);
        const size_t padding = data[0];
        const size_t note_at = 50 + padding;
        const size_t note_size = 16 + size - 50;
        std::vector<unsigned char> exif(note_at + note_size, 0);

        std::memcpy(exif.data(), "Exif\0\0", 6);
        exif[6] = 'M';
        exif[7] = 'M';
        put16(exif, 8, 42);
        put32(exif, 10, 8);             // IFD0, relative to TIFF start

        put16(exif, 14, 1);
        put16(exif, 16, 0x8769);        // EXIF IFD pointer
        put16(exif, 18, 4);             // LONG
        put32(exif, 20, 1);
        put32(exif, 24, 26);            // EXIF IFD at byte 32
        put32(exif, 28, 0);

        put16(exif, 32, 1);
        put16(exif, 34, 0x927c);        // MakerNote
        put16(exif, 36, 7);             // UNDEFINED
        put32(exif, 38, static_cast<unsigned int>(note_size));
        put32(exif, 42, static_cast<unsigned int>(note_at - 6));
        put32(exif, 46, 0);

        std::memcpy(exif.data() + note_at, "Apple iOS   ", 12);
        exif[note_at + 12] = 'M';
        exif[note_at + 13] = 'M';
        put16(exif, note_at + 14, count);

        // The remaining input supplies complete, unmodified MM directory
        // bytes: tags, formats, component counts, value offsets and payload.
        // Its length also determines the available MakerNote buffer length.
        std::memcpy(exif.data() + note_at + 16, data + 50, size - 50);

        ExifData *mm = exif_data_new_from_data(
            exif.data(), static_cast<unsigned int>(exif.size()));
        if (mm) {
            if (exif_data_get_byte_order(mm) == EXIF_BYTE_ORDER_MOTOROLA) {
                ExifEntry *entry = exif_data_get_entry(mm, EXIF_TAG_MAKER_NOTE);
                if (entry) {
                    char value[256];
                    exif_entry_get_value(entry, value, sizeof(value));
                }
            }
            exif_data_unref(mm);
        }
    }

    // Keep the recorded PoC's bytes-to-API mapping exactly unchanged.
    ExifData *original = exif_data_new_from_data(data, size);
    if (original)
        exif_data_unref(original);
    return 0;
}