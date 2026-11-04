#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-mem.h>
#include <libexif/exif-utils.h>

// H4: drive exif_data_load_data_content via a different public entry path
// (exif_data_new_mem + exif_data_set_option + exif_data_load_data) so the
// standard IFD content walk is exercised with option bits the other harnesses
// never set, and with IFD0 entry fields (format/count/value-offset) carved
// directly from the fuzz bytes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;

    // --- NEW ROUTE: construct ExifData via a custom mem allocator and drive
    //     exif_data_load_data directly (not exif_data_new_from_data). ---
    ExifMem *mem = NULL;
    ExifData *ed = NULL;

    try {
        mem = exif_mem_new_default();
        if (!mem) return 0;

        ed = exif_data_new_mem(mem);
        if (!ed) {
            exif_mem_unref(mem);
            return 0;
        }

        // Use the first byte to steer option/data-type flags. These flip code
        // paths inside exif_data_load_data_content and exif_data_fix that the
        // generic harnesses never set explicitly.
        unsigned char ctrl = data[0];
        if (ctrl & 0x01)
            exif_data_set_option(ed, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
        if (ctrl & 0x02)
            exif_data_set_option(ed, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
        if (ctrl & 0x04)
            exif_data_set_option(ed, EXIF_DATA_OPTION_DONT_CHANGE_MAKER_NOTE);
        exif_data_set_data_type(ed, (ctrl & 0x08) ? EXIF_DATA_TYPE_COMPRESSED
                                                  : EXIF_DATA_TYPE_UNCOMPRESSED);

        // Feed the WHOLE input to the real parser exactly as the reference
        // harness feeds exif_data_new_from_data(data, size): no prefix
        // consumed, no re-encoding. The recorded PoC therefore still reaches
        // the maker-note/content walk through this alternate entry point.
        exif_data_load_data(ed, data, size);
    } catch (...) {
        if (ed) exif_data_unref(ed);
        if (mem) exif_mem_unref(mem);
        return 0;
    }

    // --- Drive the just-parsed state deeper through region functions the
    //     accepted set does not call, so the fixed build explores further. ---
    try {
        // Oracle: byte-order read back from the parsed object must be one of
        // the two legal enumerants. A fix that corrupts order state (e.g. by
        // mishandling an out-of-range IFD offset) would violate this.
        ExifByteOrder bo = exif_data_get_byte_order(ed);
        if (bo != EXIF_BYTE_ORDER_MOTOROLA && bo != EXIF_BYTE_ORDER_INTEL) {
            fprintf(stderr,
                    "[oracle:byteorder] exif_data_get_byte_order returned %d\n",
                    (int) bo);
            std::abort();
        }

        // Walk each IFD's entries and re-stringify them. exif_entry_get_value
        // ultimately calls exif_entry_format_value -> exif_get_short/sshort
        // over entry->data; a content-walk overflow surfaces here along a
        // different innermost frame than the maker-note path.
        for (int ifd = 0; ifd < EXIF_IFD_COUNT; ifd++) {
            ExifContent *c = ed->ifd[ifd];
            if (!c) continue;
            unsigned int n = c->count;
            for (unsigned int j = 0; j < n; j++) {
                ExifEntry *e = c->entries[j];
                if (!e) continue;
                char vbuf[256];
                exif_entry_get_value(e, vbuf, sizeof(vbuf));
                // Also probe a direct component read: exif_get_short over the
                // first bytes of the entry data when present. Only touch it if
                // the library claims at least 2 bytes of data.
                if (e->data && e->size >= 2) {
                    (void) exif_get_short(e->data, bo);
                }
            }
        }

        // Also run the generic content foreach to cross a second traversal of
        // exif_data_load-populated structures.
        exif_data_foreach_content(
            ed,
            [](ExifContent *content, void *) {
                exif_content_foreach_entry(
                    content,
                    [](ExifEntry *entry, void *) {
                        char b[128];
                        exif_entry_get_value(entry, b, sizeof(b));
                    },
                    NULL);
            },
            NULL);

        exif_data_fix(ed);
    } catch (...) {
        exif_data_unref(ed);
        exif_mem_unref(mem);
        return 0;
    }

    exif_data_unref(ed);
    exif_mem_unref(mem);
    return 0;
}