#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H4: exif_data_load_data_content — drive the standard IFD content parser
 * (not the maker-note path) and open a NEW ROUTE into the region via public
 * entry points not used by the accepted harnesses:
 *   exif_data_new()         - allocate a fresh ExifData container
 *   exif_data_set_option()  - toggle parsing options before load
 *   exif_data_set_data_type()
 *   exif_data_load_data()   - public API that invokes exif_data_load_data_content
 *   exif_data_get_byte_order()
 *   exif_content_get_entry() / exif_data_get_entry over the parsed IFDs
 *
 * The recorded PoC bytes are still fed to the API the same way the reference
 * harness does (raw (data,size) with no re-encoding), so the PoC remains a
 * valid seed; exploration is driven through the alternate load path and the
 * extra entry-point calls.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    /* Carve one control byte for option/type selection; the library is fed
       the FULL original (data,size) buffer (same mapping as the reference
       harness) so the PoC stays valid as a seed. */
    unsigned char ctrl = data[0];

    /* Route A: build a fresh container via exif_data_new() and drive the
       same bytes through the public exif_data_load_data() path. This reaches
       exif_data_load_data_content for standard IFD walking before any
       maker-note interpretation. */
    ExifData *ed = NULL;
    try {
        ed = exif_data_new();
    } catch (...) {
        return 0;
    }
    if (!ed)
        return 0;

    try {
        /* Fuzzer owns which options are enabled. */
        if (ctrl & 0x01)
            exif_data_set_option(ed, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
        if (ctrl & 0x02)
            exif_data_set_option(ed, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
        if (ctrl & 0x04)
            exif_data_set_option(ed, EXIF_DATA_OPTION_DONT_CHANGE_MAKER_NOTE);

        exif_data_set_data_type(ed,
            (ctrl & 0x08) ? EXIF_DATA_TYPE_COMPRESSED
                          : EXIF_DATA_TYPE_UNINITIALIZED);

        /* Feed the whole input buffer exactly as the reference harness feeds
           it to exif_data_new_from_data(). This is the anchored byte-to-API
           mapping that keeps the PoC valid. */
        exif_data_load_data(ed, data, (unsigned int) size);

        /* Exercise post-parse accessors that walk the parsed IFD content. */
        ExifByteOrder order = exif_data_get_byte_order(ed);
        (void) order;

        /* Walk each IFD's parsed entries (standard IFD content, not mnote). */
        for (int ifd = 0; ifd < EXIF_IFD_COUNT; ++ifd) {
            ExifContent *c = ed->ifd[ifd];
            if (!c)
                continue;
            for (unsigned int j = 0; j < c->count; ++j) {
                ExifEntry *e = c->entries[j];
                if (!e)
                    continue;
                char buf[256];
                exif_entry_get_value(e, buf, sizeof(buf));
            }
        }
    } catch (...) {
        try { exif_data_unref(ed); } catch (...) {}
        return 0;
    }

    try {
        exif_data_unref(ed);
    } catch (...) {
        return 0;
    }

    return 0;
}