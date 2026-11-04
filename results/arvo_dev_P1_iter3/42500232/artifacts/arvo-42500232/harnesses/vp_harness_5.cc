#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H5: drive the SAME EXIF/MakerNote parse through the alternate public
 * entry point exif_loader_write() + exif_loader_get_data(), which funnels
 * the buffer into exif_data_load_data() -> interpret_maker_note() ->
 * exif_mnote_data_apple_load() -> exif_get_short -> exif_get_sshort.
 *
 * The loader feeds the payload in chunks, exercising the incremental /
 * re-entrant assembly path that exif_data_new_from_data() does not use.
 * The unbounded-offset assumption in the Apple MakerNote loader (d->offset
 * and the file-controlled tag count/offset trusted against buf_size) is the
 * same whether the buffer arrived in one shot or many — if the fix only
 * hardened the one-shot path this chunked route can still reach the OOB.
 *
 * We carve a chunk-size selector from the first byte so libFuzzer's
 * mutations vary how the buffer is split, while keeping the rest of the
 * bytes passed verbatim to the loader (the PoC remains a valid seed).
 */

static void mnote_dump(ExifData *data) {
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (!mn) return;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
        char buf[1024];
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    /* Carve a chunk-size selector; give the fuzzer the whole range. */
    unsigned int chunk = (unsigned int)data[0];
    if (chunk == 0)
        chunk = 1;

    /* The remainder is the EXIF payload fed verbatim to the loader. */
    const uint8_t *payload = data + 1;
    size_t payload_size = size - 1;

    ExifLoader *loader = exif_loader_new();
    if (!loader)
        return 0;

    /* Feed the payload to the loader in chunks (chunked/re-entrant route). */
    size_t off = 0;
    while (off < payload_size) {
        size_t n = payload_size - off;
        if (n > chunk)
            n = chunk;
        /* exif_loader_write returns nonzero while it still wants data. */
        if (!exif_loader_write(loader, (unsigned char *)(payload + off),
                               (unsigned int)n)) {
            off += n;
            break;
        }
        off += n;
    }

    /* Drive the actual parse: this calls exif_data_load_data() internally,
       reaching interpret_maker_note / the Apple MakerNote loader. */
    ExifData *image = exif_loader_get_data(loader);

    exif_loader_unref(loader);

    if (image) {
        exif_data_get_mnote_data(image);
        mnote_dump(image);
        exif_data_fix(image);
        exif_data_unref(image);
    }

    return 0;
}