#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H8: drive the SAME EXIF/Apple MakerNote content through the streaming
 * loader entry point (exif_loader_write + exif_loader_get_data) instead of
 * exif_data_new_from_data. This reaches exif_data_load_data ->
 * interpret_maker_note -> exif_mnote_data_apple_load -> exif_get_short /
 * exif_get_sshort along a path the fix for the plain parser may not harden,
 * because the loader has its own small-buffer / state-machine length logic.
 *
 * We deliberately do NOT call exif_mnote_data_get_value / mnote value
 * formatters (the unrelated exif_get_slong over-read lives there). We only
 * drive the LOAD path, which is where the root-cause unchecked offset/tcount
 * vs buf_size assumption lives.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > (1u << 20))
        return 0;

    ExifLoader *loader = exif_loader_new();
    if (!loader)
        return 0;

    /*
     * Feed the bytes through the streaming write API. The reference harness
     * passes (data, size) verbatim to the parser; here the loader is just the
     * alternate conduit, so we hand it the same unmodified bytes. We let the
     * fuzzer control whether to deliver in one shot or in chunks by carving a
     * single split point from the first byte -- this exercises the loader's
     * small-buffer state machine without re-encoding the payload.
     */
    const unsigned char *buf = data + 0;  /* full payload unchanged */

    /* Derive a chunk size from the first byte, but keep ALL bytes. */
    unsigned int split = ((unsigned int)data[0]) + 1u;  /* 1..256 */
    if (split >= size)
        split = (unsigned int)size;

    unsigned int off = 0;
    while (off < size) {
        unsigned int chunk = split;
        if (off + chunk > size)
            chunk = (unsigned int)size - off;
        /* exif_loader_write takes a non-const unsigned char *; cast is safe,
           the library only reads from it. */
        unsigned char ret = exif_loader_write(
            loader, const_cast<unsigned char *>(buf + off), chunk);
        off += chunk;
        if (!ret)
            break;  /* loader has consumed/finished what it wants */
    }

    /*
     * This ultimately invokes exif_data_load_data on the accumulated EXIF
     * block, driving interpret_maker_note and the Apple MakerNote loader --
     * the trigger gate for the root-cause over-read.
     */
    ExifData *ed = exif_loader_get_data(loader);

    if (ed) {
        /*
         * Stay strictly on the load/structural path. Touch the parsed tree
         * only in ways that do not enter the MakerNote value formatters where
         * the unrelated exif_get_slong over-read lives.
         */
        exif_data_get_byte_order(ed);
        exif_data_get_mnote_data(ed);  /* structural access, no value format */
        exif_data_unref(ed);
    }

    exif_loader_unref(loader);
    return 0;
}