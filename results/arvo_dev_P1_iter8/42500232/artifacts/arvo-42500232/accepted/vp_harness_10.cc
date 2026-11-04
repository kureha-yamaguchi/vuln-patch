#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H4: drive the standard IFD content parser (exif_data_load_data_content /
 * exif_data_load_data_entry) which walks IFD entries at file-controlled
 * offsets and calls exif_get_short on each entry's tag/format/count. The same
 * trust-the-file-offset assumption that overflows in the maker-note loader
 * can over-read the IFD walk itself.
 *
 * Route differences from the accepted set:
 *   - We build an ExifData via exif_data_new() + exif_data_load_data() instead
 *     of only exif_data_new_from_data(), exercising exif_data_set_option /
 *     exif_data_set_data_type as distinct public entry points.
 *   - After parsing we walk the content with exif_content_get_entry,
 *     exif_data_get_byte_order, exif_tag_get_name — none called by the set.
 *
 * The PoC bytes-to-API mapping is preserved: (data,size) is handed to
 * exif_data_load_data() verbatim, so the recorded PoC still reaches the
 * maker-note path and the anchored crash.
 */

static void content_cb(ExifContent *content, void *user_data) {
    if (!content) return;
    ExifData *d = (ExifData *)user_data;
    ExifByteOrder o = exif_data_get_byte_order(d);
    (void)o;
    /* Probe a handful of standard tags via exif_content_get_entry, which
     * forces the entry list produced by exif_data_load_data_content to be
     * read back. */
    static const ExifTag tags[] = {
        EXIF_TAG_IMAGE_WIDTH,
        EXIF_TAG_IMAGE_LENGTH,
        EXIF_TAG_MAKE,
        EXIF_TAG_MODEL,
        EXIF_TAG_ORIENTATION,
        EXIF_TAG_MAKER_NOTE,
    };
    for (unsigned i = 0; i < sizeof(tags) / sizeof(tags[0]); ++i) {
        ExifEntry *e = exif_content_get_entry(content, tags[i]);
        if (e) {
            const char *nm = exif_tag_get_name(e->tag);
            (void)nm;
            char buf[256];
            exif_entry_get_value(e, buf, sizeof(buf));
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    static bool initialized = false;
    if (!initialized) {
        initialized = true;
    }

    try {
        /* Construct an ExifData shell and set options/type from the first
         * fuzz byte, taking a different public construction path than
         * exif_data_new_from_data. Then feed the PoC bytes verbatim to
         * exif_data_load_data, preserving the reference mapping. */
        ExifData *ed = exif_data_new();
        if (!ed)
            return 0;

        unsigned char sel = data[0];

        /* Toggle real options the parser reads during content walking. */
        if (sel & 0x01)
            exif_data_set_option(ed, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
        if (sel & 0x02)
            exif_data_set_option(ed, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
        if (sel & 0x04)
            exif_data_set_option(ed, EXIF_DATA_OPTION_DONT_CHANGE_MAKER_NOTE);

        exif_data_set_data_type(ed,
            (sel & 0x08) ? EXIF_DATA_TYPE_COMPRESSED
                         : EXIF_DATA_TYPE_UNKNOWN);

        /* ANCHOR: same bytes, same mapping as the reference harness, driven
         * through exif_data_load_data directly (not new_from_data). This is
         * what reaches exif_data_load_data_content / _entry and the IFD walk. */
        exif_data_load_data(ed, data, (unsigned int)size);

        /* Explore the parsed state through the content reader: this forces
         * the entries the IFD walk produced to be materialised and read. */
        exif_data_foreach_content(ed, content_cb, ed);

        /* Also exercise the maker-note enumeration (sibling of the walk). */
        ExifMnoteData *mn = exif_data_get_mnote_data(ed);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char vbuf[512];
                exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
            }
        }

        exif_data_unref(ed);
    } catch (...) {
        return 0;
    }

    return 0;
}