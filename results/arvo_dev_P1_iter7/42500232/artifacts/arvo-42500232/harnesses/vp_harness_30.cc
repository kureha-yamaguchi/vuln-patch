#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H8: reach exif_data_load_data -> interpret_maker_note -> Apple MakerNote
 * load through the STREAMING loader path (exif_loader_write chunked +
 * exif_loader_get_data) instead of exif_data_new_from_data.
 *
 * The PoC seed begins "Exif\0\0II*\0..." which is exactly what the loader's
 * small-buffer format detector keys on; feeding it in small, fuzzer-chosen
 * chunks exercises the EL_READ / EL_SKIP_BYTES / b[] fill state machine
 * before the same offset/tcount trust bug in the Apple loader is hit.
 *
 * The first byte of the fuzz input selects a chunk size so libFuzzer can
 * vary how the stream is split across exif_loader_write calls. The rest of
 * the bytes are passed through verbatim (same bytes-to-API mapping as the
 * reference harness, just delivered via the loader).
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    /* Carve a chunk size from the first byte; keep the remainder verbatim as
       the actual EXIF/Apple payload. Give libFuzzer the full range: a chunk
       of 0 is coerced to 1 so we always make progress, otherwise 1..255. */
    unsigned int chunk = (unsigned int) data[0];
    if (chunk == 0)
        chunk = 1;

    const unsigned char *payload = data + 1;
    unsigned int plen = (unsigned int) (size - 1);

    ExifLoader *eld = exif_loader_new();
    if (!eld)
        return 0;

    /* Stream the payload into the loader in fuzzer-sized chunks, exercising
       the chunked state machine (b[] fill, EL_SKIP_BYTES, EL_READ). */
    unsigned int off = 0;
    while (off < plen) {
        unsigned int n = plen - off;
        if (n > chunk)
            n = chunk;
        /* exif_loader_write takes a non-const buffer; copy the slice. */
        unsigned char *tmp = (unsigned char *) malloc(n ? n : 1);
        if (!tmp)
            break;
        memcpy(tmp, payload + off, n);
        unsigned char cont = exif_loader_write(eld, tmp, n);
        free(tmp);
        off += n;
        if (!cont)
            break; /* loader says it has what it needs / is done */
    }

    /* Finalize: this is the other public route into exif_data_load_data,
       which dispatches through interpret_maker_note into the Apple
       MakerNote loader (the faulting region). */
    ExifData *ed = exif_loader_get_data(eld);

    if (ed) {
        /* Drive the parsed state a little further to exercise the
           MakerNote value-interpretation siblings post-load. */
        ExifMnoteData *mn = exif_data_get_mnote_data(ed);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char buf[256];
                exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
            }
        }
        exif_data_unref(ed);
    }

    exif_loader_unref(eld);
    return 0;
}