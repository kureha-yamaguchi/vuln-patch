#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <stdint.h>
#include <string.h>
#include <vector>

static void put16(std::vector<unsigned char> &b, size_t at, unsigned int v) {
    b[at] = static_cast<unsigned char>(v);
    b[at + 1] = static_cast<unsigned char>(v >> 8);
}

static void put32(std::vector<unsigned char> &b, size_t at, unsigned int v) {
    for (unsigned int i = 0; i < 4; ++i)
        b[at + i] = static_cast<unsigned char>(v >> (8 * i));
}

static void visit_entry(ExifEntry *entry, void *) {
    char value[128];
    exif_entry_get_value(entry, value, sizeof(value));
}

static void visit_content(ExifContent *content, void *) {
    exif_content_foreach_entry(content, visit_entry, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 34 || size > 1024 * 1024)
        return 0;

    // Exercise the Canon loader before parsing the unchanged seed, which may
    // crash in the already-known Apple loader on the vulnerable checkout.
    const size_t copied = size < 2048 ? size : 2048;
    const size_t note_start = 6 + 96;
    const size_t note_size = 64 + copied;
    std::vector<unsigned char> exif(note_start + note_size, 0);

    memcpy(exif.data(), "Exif\0\0II", 8);
    put16(exif, 8, 42);
    put32(exif, 10, 8);               // IFD0, relative to the TIFF header.

    put16(exif, 14, 2);               // IFD0: Make and ExifIFDPointer.
    put16(exif, 16, 0x010f);          // Make
    put16(exif, 18, 2);               // ASCII
    put32(exif, 20, 6);
    put32(exif, 24, 40);
    put16(exif, 28, 0x8769);          // ExifIFDPointer
    put16(exif, 30, 4);               // LONG
    put32(exif, 32, 1);
    put32(exif, 36, 56);
    memcpy(exif.data() + 46, "Canon", 6);

    put16(exif, 62, 1);               // EXIF IFD: MakerNote.
    put16(exif, 64, 0x927c);
    put16(exif, 66, 7);               // UNDEFINED
    put32(exif, 68, static_cast<unsigned int>(note_size));
    put32(exif, 72, 96);

    // Canon's MakerNote starts with a tag count and twelve-byte records.
    // Keep the count, format, component count and value offset as full-width
    // fuzz-controlled fields. These positions also give the recorded seed
    // one tag with a non-inline value.
    unsigned char *note = exif.data() + note_start;
    memcpy(note + 14, data, copied);
    memcpy(note + 64, data, copied);
    memcpy(note, data + 14, 2);       // Tag count
    memcpy(note + 2, data + 16, 2);   // Tag
    memcpy(note + 4, data + 24, 2);   // Format
    memcpy(note + 6, data + 26, 4);   // Components
    memcpy(note + 10, data + 30, 4);  // Value offset

    ExifData *canon =
        exif_data_new_from_data(exif.data(), static_cast<unsigned int>(exif.size()));
    if (canon) {
        // Public entry and traversal APIs operate on the Canon-selected parse.
        ExifEntry *maker = exif_data_get_entry(canon, EXIF_TAG_MAKER_NOTE);
        if (maker)
            visit_entry(maker, NULL);
        exif_data_foreach_content(canon, visit_content, NULL);
        exif_data_unref(canon);
    }

    // Preserve the reference target's byte-for-byte input mapping.
    ExifData *original =
        exif_data_new_from_data(data, static_cast<unsigned int>(size));
    if (original)
        exif_data_unref(original);

    return 0;
}