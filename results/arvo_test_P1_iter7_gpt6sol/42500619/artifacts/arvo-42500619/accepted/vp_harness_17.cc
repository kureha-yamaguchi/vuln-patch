#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <stdint.h>
#include <vector>

static void put16(std::vector<unsigned char>& b, size_t p, unsigned int v) {
    b[p] = static_cast<unsigned char>(v);
    b[p + 1] = static_cast<unsigned char>(v >> 8);
}

static void put32(std::vector<unsigned char>& b, size_t p, unsigned int v) {
    put16(b, p, v);
    put16(b, p + 2, v >> 16);
}

struct EntryContext {
    ExifMem* mem;
    bool inserted;
};

static void add_entry_before_load(ExifContent* content, void* user_data) {
    EntryContext* ctx = static_cast<EntryContext*>(user_data);
    if (ctx->inserted || !ctx->mem) return;
    ctx->inserted = true;

    ExifEntry* entry = exif_entry_new_mem(ctx->mem);
    if (!entry) return;
    exif_content_add_entry(content, entry);
    exif_entry_unref(entry);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size >= 34) {
        // Keep the Olympus container small; do not restrict the fuzzed
        // directory count, component count, format, or value offset.
        const size_t copied = (size - 22 < 4096) ? size - 22 : 4096;
        std::vector<unsigned char> exif(80 + copied, 0);

        exif[0] = 'E'; exif[1] = 'x'; exif[2] = 'i'; exif[3] = 'f';
        exif[6] = 'I'; exif[7] = 'I';
        put16(exif, 8, 42);
        put32(exif, 10, 8);                 // IFD0, relative to TIFF start

        put16(exif, 14, 2);
        put16(exif, 16, 0x010f);            // Make
        put16(exif, 18, 2);                 // ASCII
        put32(exif, 20, 8);
        put32(exif, 24, 56);                // "OLYMPUS" at byte 62
        put16(exif, 28, 0x8769);            // Exif IFD pointer
        put16(exif, 30, 4);
        put32(exif, 32, 1);
        put32(exif, 36, 38);                // Exif IFD at byte 44

        put16(exif, 44, 1);
        put16(exif, 46, 0x927c);            // MakerNote
        put16(exif, 48, 7);                 // UNDEFINED
        put32(exif, 50, static_cast<unsigned int>(10 + copied));
        put32(exif, 54, 64);                // MakerNote at byte 70

        const unsigned char make[] = {
            'O', 'L', 'Y', 'M', 'P', 'U', 'S', 0
        };
        for (size_t i = 0; i < sizeof(make); ++i) exif[62 + i] = make[i];

        exif[70] = 'O'; exif[71] = 'L'; exif[72] = 'Y';
        exif[73] = 'M'; exif[74] = 'P'; exif[75] = 0;
        exif[76] = 1;                      // Olympus v1, Intel order
        exif[77] = 0;
        exif[78] = data[14];               // Unrestricted directory count
        exif[79] = data[15];
        for (size_t i = 0; i < copied; ++i)
            exif[80 + i] = data[22 + i];   // Entries, offsets, and payload

        ExifData* parsed = exif_data_new_from_data(
            exif.data(), static_cast<unsigned int>(exif.size()));
        if (parsed) {
            // Query the entry produced by this Olympus-specific parse.
            (void)exif_data_get_entry(parsed, EXIF_TAG_MAKER_NOTE);
            exif_data_unref(parsed);
        }

        // A separate load exercises the same Olympus bytes with a content
        // entry already present, rather than only a newly created ExifData.
        ExifData* populated = exif_data_new();
        ExifMem* mem = exif_mem_new_default();
        if (populated && mem) {
            EntryContext ctx = {mem, false};
            exif_data_foreach_content(populated, add_entry_before_load, &ctx);
            exif_data_load_data(populated, exif.data(),
                                static_cast<unsigned int>(exif.size()));
        }
        if (populated) exif_data_unref(populated);
        if (mem) exif_mem_unref(mem);
    }

    // Preserve the reference target's direct, unmodified PoC-to-API mapping.
    ExifData* original = exif_data_new_from_data(data, size);
    if (original) exif_data_unref(original);
    return 0;
}