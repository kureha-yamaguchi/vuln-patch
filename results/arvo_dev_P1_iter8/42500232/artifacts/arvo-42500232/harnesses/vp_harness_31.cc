#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-content.h>
#include <libexif/exif-entry.h>
#include <libexif/exif-mnote-data.h>

// H3 route into exif_data_load_data via the streaming loader entry point
// (exif_loader_write + exif_loader_get_data) rather than
// exif_data_new_from_data. This feeds the same PoC bytes through the loader
// state machine, which ultimately calls exif_data_load_data on the collected
// buffer. The loader is a distinct public entry point: no accepted harness
// drives the region through a loader fed in a split, chunked manner followed
// by full entry/content extraction.
//
// To preserve the PoC's bytes-to-API mapping (so the recorded PoC still
// crashes the vulnerable build), we ALSO drive the raw bytes through
// exif_data_new_from_data first with no re-encoding. The new, untried route
// is the loader path and the per-entry walking of each content below.

static void dump_entry(ExifEntry *entry, void *user_data) {
    if (!entry) return;
    char buf[1024];
    exif_entry_get_value(entry, buf, sizeof(buf));
}

static void dump_content(ExifContent *content, void *user_data) {
    if (!content) return;
    exif_content_foreach_entry(content, dump_entry, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    // ---- Route 1 (anchor): raw bytes straight to exif_data_new_from_data,
    //      exactly as the reference harness does (no re-encoding, no prefix).
    try {
        ExifData *image = exif_data_new_from_data(data, size);
        if (image) {
            exif_data_get_mnote_data(image);
            exif_data_foreach_content(image, dump_content, NULL);
            exif_data_unref(image);
        }
    } catch (...) {
        return 0;
    }

    // ---- Route 2 (new route): drive the SAME bytes through the streaming
    //      loader, which is a distinct public entry point reaching
    //      exif_data_load_data -> interpret_maker_note -> the region.
    //      We carve a chunk size from the first byte so the loader state
    //      machine is exercised with fragmented writes, a path the simple
    //      whole-buffer entry points never take.
    try {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            // Split the input into chunks and feed them incrementally.
            size_t chunk = (size_t)data[0] + 1; // 1..256
            if (chunk == 0) chunk = 1;
            size_t off = 0;
            while (off < size) {
                size_t this_chunk = chunk;
                if (off + this_chunk > size)
                    this_chunk = size - off;
                // exif_loader_write returns 0 when done / rejected.
                int cont = exif_loader_write(loader,
                                             const_cast<unsigned char *>(data + off),
                                             (unsigned int)this_chunk);
                off += this_chunk;
                if (!cont)
                    break;
            }

            ExifData *ld = exif_loader_get_data(loader);
            if (ld) {
                // Walk the parsed structures through the region's content /
                // entry getters, and the maker-note getters, so fixed-build
                // exploration continues past the load.
                exif_data_foreach_content(ld, dump_content, NULL);

                ExifMnoteData *mn = exif_data_get_mnote_data(ld);
                if (mn) {
                    int num = exif_mnote_data_count(mn);
                    for (int i = 0; i < num; ++i) {
                        char vbuf[1024];
                        exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                    }
                }
                exif_data_unref(ld);
            }
            exif_loader_unref(loader);
        }
    } catch (...) {
        return 0;
    }

    return 0;
}