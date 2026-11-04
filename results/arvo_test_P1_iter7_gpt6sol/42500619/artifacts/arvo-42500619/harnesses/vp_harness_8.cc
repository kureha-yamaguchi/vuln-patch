#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <stdint.h>
#include <string.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 1024 * 1024) return 0;

    // Exercise the streaming route first, using identical bytes in chunks.
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        if (size != 0) {
            // exif_loader_write takes a mutable buffer; keep the fuzz input
            // unchanged for the direct call below.
            unsigned char *copy =
                static_cast<unsigned char *>(malloc(size));
            if (copy) {
                memcpy(copy, data, size);
                const size_t chunk_size =
                    1 + ((static_cast<unsigned int>(data[0]) ^
                          static_cast<unsigned int>(data[size - 1])) % 64);
                for (size_t pos = 0; pos < size;) {
                    size_t count = size - pos;
                    if (count > chunk_size) count = chunk_size;
                    exif_loader_write(loader, copy + pos,
                                      static_cast<unsigned int>(count));
                    pos += count;
                }
                free(copy);
            }
        }

        ExifData *streamed = exif_loader_get_data(loader);
        if (streamed) exif_data_unref(streamed);
        exif_loader_unref(loader);
    }

    // Preserve the reference harness's exact PoC-to-API mapping.
    ExifData *direct =
        exif_data_new_from_data(data, static_cast<unsigned int>(size));
    if (direct) exif_data_unref(direct);
    return 0;
}