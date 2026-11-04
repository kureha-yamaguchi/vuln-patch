#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdint.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!size || size > (1u << 20))
        return 0;

    // Exercise the streaming route first. Chunk boundaries vary with the
    // input, but the loader receives every byte in its original order.
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        size_t pos = 0;
        while (pos < size) {
            size_t chunk = 1u + data[pos];
            if (chunk > size - pos)
                chunk = size - pos;
            exif_loader_write(loader, data + pos,
                              static_cast<unsigned int>(chunk));
            pos += chunk;
        }

        ExifData *streamed = exif_loader_get_data(loader);
        if (streamed) {
            exif_data_get_mnote_data(streamed);
            exif_data_unref(streamed);
        }
        exif_loader_unref(loader);
    }

    // Preserve the reference target's direct, unmodified PoC mapping.
    ExifData *direct = exif_data_new_from_data(data, size);
    if (direct)
        exif_data_unref(direct);

    return 0;
}