#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Exercise the mnote entries through the public value accessor so we actually
   touch the data the apple_load loop filled in (and any over-read sizes). */
static int mnote_walk(ExifData *data) {
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (!mn) return -1;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
        char buf[256];
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        exif_mnote_data_get_name(mn, i);
        exif_mnote_data_get_title(mn, i);
        exif_mnote_data_get_description(mn, i);
    }
    return num;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    /* ---- Path A: the SAME input shape, but via the streaming loader entry
       point (exif_loader_get_data), fed in several chunks. This reaches the
       identical exif_data_load_data -> interpret_maker_note ->
       exif_mnote_data_apple_load code, but through exif_loader_* so the stack
       to exif_get_sshort differs from the already-walked new_from_data path. */
    int loader_count = -2;
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            /* Feed in chunks derived from the input so re-entrant/partial
               buffering of the loader is exercised too. */
            size_t chunk = (size > 7) ? (1 + (data[0] % 64)) : size;
            if (chunk == 0) chunk = 1;
            size_t off = 0;
            while (off < size) {
                size_t n = chunk;
                if (off + n > size) n = size - off;
                /* exif_loader_write returns 0 when it has enough / is done. */
                if (!exif_loader_write(loader, const_cast<unsigned char *>(data + off),
                                       (unsigned int) n))
                    break;
                off += n;
            }
            ExifData *ed = exif_loader_get_data(loader);
            if (ed) {
                loader_count = mnote_walk(ed);
                exif_data_unref(ed);
            }
            exif_loader_unref(loader);
        }
    }

    /* ---- Path B: the reference bytes-to-API mapping (keeps the PoC valid as a
       seed). Same input, decoded directly. */
    int direct_count = -2;
    {
        ExifData *image = exif_data_new_from_data(data, (unsigned int) size);
        if (image) {
            direct_count = mnote_walk(image);
            exif_data_save_data(image, nullptr, nullptr); /* no-op guard */
            exif_data_fix(image);
            exif_data_unref(image);
        }
    }

    /* ---- Oracle: equivalent-inputs relation. Two public decode entry points,
       given byte-for-byte identical EXIF data, must agree on how many MakerNote
       entries they parsed. The loader only differs by how the SAME bytes were
       delivered; a divergence in the parsed mnote count means one path's
       bound/stride accounting disagrees with the other's — exactly the class of
       mismatch (stride-6 sanity check vs stride-12 loop) at the root of this
       bug. We only assert when BOTH paths successfully produced mnote data. */
    if (loader_count >= 0 && direct_count >= 0 &&
        loader_count != direct_count) {
        fprintf(stderr,
                "[oracle:mnote-count-divergence] loader parsed %d entries but "
                "direct new_from_data parsed %d from identical bytes\n",
                loader_count, direct_count);
        std::abort();
    }

    return 0;
}