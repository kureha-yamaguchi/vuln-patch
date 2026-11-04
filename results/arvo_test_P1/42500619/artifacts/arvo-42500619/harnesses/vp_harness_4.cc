#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Count the MakerNote entries for a parsed ExifData, or -1 if none. */
static int mnote_count(ExifData *d) {
    if (!d) return -1;
    ExifMnoteData *mn = exif_data_get_mnote_data(d);
    if (!mn) return -1;
    int n = exif_mnote_data_count(mn);
    /* Touch each entry to drive value extraction through the same bytes. */
    for (int i = 0; i < n; ++i) {
        char buf[256];
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    }
    return n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /*
     * Route A (NEW): incremental ExifLoader path. Deliver the SAME bytes
     * (no re-encoding, no length prefix) but split across multiple
     * exif_loader_write() calls so the loader's internal reassembly code
     * runs before exif_loader_get_data() -> exif_data_load_data() ->
     * interpret_maker_note() -> exif_mnote_data_apple_load().
     *
     * The split point is carved from the input itself so mutations vary it.
     */
    ExifData *loaded = nullptr;
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            size_t split = 0;
            if (size >= 2) {
                /* derive a split offset in [1, size-1] from first byte */
                split = 1 + (static_cast<size_t>(data[0]) % (size - 1));
            }

            if (split == 0 || split >= size) {
                exif_loader_write(loader,
                                  const_cast<unsigned char *>(data),
                                  static_cast<unsigned int>(size));
            } else {
                /* first chunk */
                exif_loader_write(loader,
                                  const_cast<unsigned char *>(data),
                                  static_cast<unsigned int>(split));
                /* remainder, possibly in several byte-sized dribbles for the
                 * tail to stress the reassembly state machine further */
                size_t pos = split;
                size_t stride = 1 + (static_cast<size_t>(data[size - 1]) & 0x3f);
                while (pos < size) {
                    size_t chunk = size - pos;
                    if (chunk > stride) chunk = stride;
                    exif_loader_write(loader,
                                      const_cast<unsigned char *>(data + pos),
                                      static_cast<unsigned int>(chunk));
                    pos += chunk;
                }
            }

            loaded = exif_loader_get_data(loader);
            exif_loader_unref(loader);
        }
    }

    int count_loader = mnote_count(loaded);

    /*
     * Route B (anchor): the recorded PoC was shaped for the direct call.
     * Same (data, size), same mapping -> reproduces the known crash site
     * on the vulnerable build, and on the fixed build serves as the
     * reference parse for the metamorphic oracle below.
     */
    ExifData *direct = exif_data_new_from_data(data,
                                               static_cast<unsigned int>(size));
    int count_direct = mnote_count(direct);

    /*
     * Metamorphic oracle: the loader (reassembled from arbitrary chunking)
     * and the one-shot parser consume the IDENTICAL byte stream. Any correct
     * implementation must reach the same conclusion about the MakerNote:
     * either both find one with the same entry count, or neither does.
     * A disagreement means delivery-order affected the parse of fixed bytes,
     * which no correct decoder should allow.
     *
     * Only assert when BOTH produced an ExifData object (otherwise the
     * loader may legitimately reject a prefix-based stream the one-shot
     * parser accepts, which is not a decode-correctness violation).
     */
    if (loaded && direct) {
        if (count_loader != count_direct) {
            fprintf(stderr,
                    "[oracle:mnote-route-divergence] loader=%d direct=%d "
                    "(same bytes, different MakerNote entry count)\n",
                    count_loader, count_direct);
            std::abort();
        }
    }

    if (direct)
        exif_data_unref(direct);
    if (loaded)
        exif_data_unref(loaded);

    return 0;
}