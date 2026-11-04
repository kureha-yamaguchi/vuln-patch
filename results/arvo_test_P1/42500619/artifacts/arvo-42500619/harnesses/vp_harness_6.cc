#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Count MakerNote entries, exercising the mnote accessors along the way. */
static int mnote_count_and_walk(ExifData *data) {
    if (!data) return -1;
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (!mn) return -1;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
        char buf[256];
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    }
    return num;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    /*
     * ROUTE A (new): drive the exact same bytes into the parser through
     * ExifLoader. exif_loader_get_data() -> exif_data_load_data() ->
     * interpret_maker_note() -> exif_mnote_data_load() ->
     * exif_mnote_data_apple_load(). This is the sibling entry path
     * (exif-loader.c:424) that no accepted harness reaches via the loader.
     *
     * Feed in chunks so the loader's own length/accumulation logic runs,
     * rather than handing the whole buffer at once. The bytes-to-API
     * mapping is preserved: raw (data,size) with no re-encoding.
     */
    ExifLoader *loader = exif_loader_new();
    int count_loader = -1;
    ExifData *data_from_loader = NULL;
    if (loader) {
        size_t off = 0;
        /* Chunk size derived from the input itself to vary loader state. */
        size_t chunk = (size_t)data[0] + 1;
        if (chunk == 0) chunk = 1;
        while (off < size) {
            size_t n = size - off;
            if (n > chunk) n = chunk;
            /* exif_loader_write returns 0 when it has all it needs. */
            unsigned char ret = exif_loader_write(loader,
                                                  (unsigned char *)(data + off),
                                                  (unsigned int)n);
            off += n;
            if (ret == 0) break;
        }

        data_from_loader = exif_loader_get_data(loader);
        if (data_from_loader) {
            count_loader = mnote_count_and_walk(data_from_loader);
            exif_data_fix(data_from_loader);
        }
        exif_loader_unref(loader);
    }

    /*
     * ROUTE B (anchor): the original PoC mapping — raw bytes straight into
     * exif_data_new_from_data(). On the vulnerable build this reproduces the
     * known SEGV in exif_mnote_data_apple_load; on the fixed build it runs
     * to completion so the metamorphic oracle below can fire.
     */
    ExifData *data_direct = exif_data_new_from_data(data, (unsigned int)size);
    int count_direct = -1;
    if (data_direct) {
        count_direct = mnote_count_and_walk(data_direct);
    }

    /*
     * METAMORPHIC ORACLE: two distinct public entry points
     * (exif_loader_get_data vs exif_data_new_from_data) consume the SAME
     * bytes and must produce the SAME number of parsed MakerNote entries.
     * If both routes succeeded in producing a MakerNote and they disagree,
     * a correct implementation has been violated.
     */
    if (data_from_loader && data_direct &&
        count_loader >= 0 && count_direct >= 0 &&
        count_loader != count_direct) {
        fprintf(stderr,
                "[oracle:mnote-count-mismatch] loader=%d direct=%d\n",
                count_loader, count_direct);
        std::abort();
    }

    if (data_from_loader) exif_data_unref(data_from_loader);
    if (data_direct) exif_data_unref(data_direct);

    return 0;
}