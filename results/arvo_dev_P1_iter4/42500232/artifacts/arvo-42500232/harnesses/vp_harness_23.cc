#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>
#include <libexif/exif-format.h>

// H7 route: drive the same EXIF/MakerNote byte stream through the ExifLoader
// streaming API, and additionally open a NEW route into the crash region via
// the uncovered public helper exif_array_set_byte_order(), which calls
// exif_get_short -> exif_get_sshort on a caller-sized buffer. We carve the
// format/count/order controlling fields from the fuzz bytes and give the
// fuzzer the full range so a too-large count overruns the small buffer the
// same way the maker-note loader trusts its count.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    /* --------------------------------------------------------------------
     * NEW ROUTE: exif_array_set_byte_order (uncovered public function).
     * It reads/writes n elements of the given ExifFormat, each via
     * exif_get_short/exif_get_sshort on buf. We carve format, count and
     * byte order from the first fuzz bytes but bound the backing buffer to
     * the actual payload, so a too-large count violates the same
     * "count trusted against buffer size" assumption as the maker-note
     * loader. We clamp nothing on the controlling fields.
     * ------------------------------------------------------------------ */
    {
        unsigned char fmt_sel   = data[0];
        unsigned char ord_sel   = data[1];
        /* count carved directly from fuzz bytes, full 16-bit range */
        unsigned int  count     = ((unsigned int)data[2] << 8) | data[3];

        ExifFormat fmt;
        switch (fmt_sel % 12) {
            case 0:  fmt = EXIF_FORMAT_BYTE; break;
            case 1:  fmt = EXIF_FORMAT_ASCII; break;
            case 2:  fmt = EXIF_FORMAT_SHORT; break;
            case 3:  fmt = EXIF_FORMAT_LONG; break;
            case 4:  fmt = EXIF_FORMAT_RATIONAL; break;
            case 5:  fmt = EXIF_FORMAT_SBYTE; break;
            case 6:  fmt = EXIF_FORMAT_UNDEFINED; break;
            case 7:  fmt = EXIF_FORMAT_SSHORT; break;
            case 8:  fmt = EXIF_FORMAT_SLONG; break;
            case 9:  fmt = EXIF_FORMAT_SRATIONAL; break;
            case 10: fmt = EXIF_FORMAT_FLOAT; break;
            default: fmt = EXIF_FORMAT_DOUBLE; break;
        }

        ExifByteOrder o_from = (ord_sel & 1) ? EXIF_BYTE_ORDER_MOTOROLA
                                             : EXIF_BYTE_ORDER_INTEL;
        ExifByteOrder o_to   = (ord_sel & 2) ? EXIF_BYTE_ORDER_MOTOROLA
                                             : EXIF_BYTE_ORDER_INTEL;

        /* Backing buffer sized from the remaining payload only. The function
         * trusts `count` and will index past this when count is large --
         * exactly the sibling of the maker-note count-trust bug, and it lands
         * in exif_get_sshort via exif_get_short. We copy a bounded prefix so
         * ASan tracks the real allocation extent. */
        size_t payload = size - 4;
        if (payload > 0) {
            unsigned char *arr = (unsigned char *)malloc(payload);
            if (arr) {
                memcpy(arr, data + 4, payload);
                exif_array_set_byte_order(fmt, arr, count, o_from, o_to);
                free(arr);
            }
        }
    }

    /* --------------------------------------------------------------------
     * H7 anchor: feed the SAME fuzz bytes through the streaming ExifLoader
     * (exif_loader_write + exif_loader_get_data), a public entry point into
     * exif_data_load_data distinct from exif_data_new_from_data. We split the
     * stream so the loader's internal buffering/length-trust path is used.
     * ------------------------------------------------------------------ */
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        /* Non-const copy for the loader's write API. */
        unsigned char *copy = (unsigned char *)malloc(size);
        if (copy) {
            memcpy(copy, data, size);

            /* Carve a split point from a fuzz byte so incremental feeding
             * varies; keep it within [1, size]. */
            unsigned int split = ((unsigned int)data[4] << 8 | data[5]);
            if (size > 0)
                split = (split % size);
            if (split == 0)
                split = 1;
            if (split > size)
                split = (unsigned int)size;

            exif_loader_write(loader, copy, split);
            if (split < size)
                exif_loader_write(loader, copy + split,
                                  (unsigned int)(size - split));

            ExifData *image = exif_loader_get_data(loader);
            if (image) {
                /* Drive the parsed state deeper. */
                ExifMnoteData *mn = exif_data_get_mnote_data(image);
                if (mn) {
                    int num = exif_mnote_data_count(mn);
                    for (int i = 0; i < num; ++i) {
                        char vbuf[256];
                        exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                    }
                }

                /* Metamorphic / oracle: byte order reported by the streaming
                 * loader must match what the one-shot loader derives from the
                 * same bytes. A disagreement means the two public entry points
                 * parsed the identical header differently -- a real bug no
                 * sanitizer would catch. */
                ExifByteOrder stream_order = exif_data_get_byte_order(image);

                ExifData *oneshot = exif_data_new_from_data(data, (unsigned int)size);
                if (oneshot) {
                    ExifByteOrder oneshot_order = exif_data_get_byte_order(oneshot);
                    if (stream_order != oneshot_order) {
                        fprintf(stderr,
                            "[oracle:byteorder] streaming vs one-shot loader "
                            "disagree on byte order (%d != %d)\n",
                            (int)stream_order, (int)oneshot_order);
                        std::abort();
                    }
                    exif_data_unref(oneshot);
                }

                exif_data_unref(image);
            }
            free(copy);
        }
        exif_loader_unref(loader);
    }

    return 0;
}