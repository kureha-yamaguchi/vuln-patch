#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>
#include <libexif/exif-format.h>
#include <libexif/exif-mem.h>
#include <stddef.h>
#include <stdlib.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

/*
 * H7: exif_data_load_data root-cause probe via a DISTINCT route.
 *
 * Primary (anchor): feed (data,size) to exif_data_new_from_data EXACTLY like
 * the reference harness so the recorded PoC still drives the known path.
 *
 * NEW ROUTE / NEW FUNCTIONS: before touching the mnote data generically, we
 * independently re-derive the quantities the vulnerable apple loader trusts
 * (d->offset + 6, tcount, per-entry dsize) directly from the EXIF/TIFF bytes
 * using the uncovered low-level primitives exif_get_short / exif_get_long /
 * exif_format_get_size and a scratch buffer from exif_mem_new_default /
 * exif_mem_alloc. We then assert a relation that MUST hold for any correct
 * implementation: if the library successfully produced MakerNote entries, then
 * for each entry the offset arithmetic the loader performed must land inside
 * the segment it was handed. A violation means the loader accepted an
 * out-of-bounds offset without faulting -- a sibling of the SEGV that a fix
 * which merely suppressed the crash symptom would leave behind.
 */

static ExifData *parse_segment(const unsigned char *d, unsigned int ds,
                               const unsigned char **out_tiff,
                               unsigned int *out_tiff_len) {
    /* Mirror the header handling just enough to locate the TIFF block when
     * the input starts with the EXIF header (the PoC variant: "Exif\0\0"). */
    *out_tiff = NULL;
    *out_tiff_len = 0;
    if (ds >= 6 && !memcmp(d, "Exif\0\0", 6)) {
        if (ds >= 14) {
            *out_tiff = d + 6;          /* TIFF header starts after "Exif\0\0" */
            *out_tiff_len = ds - 6;
        }
    }
    return NULL;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- ANCHOR: identical byte-to-API mapping as the reference harness ---- */
    ExifData *image = exif_data_new_from_data(data, size);
    if (!image)
        return 0;

    /* ---- NEW ROUTE: independent re-derivation using uncovered primitives ---- */
    /* Locate the TIFF block for the PoC's "Exif\0\0" variant. */
    const unsigned char *tiff = NULL;
    unsigned int tiff_len = 0;
    parse_segment(data, (unsigned int)size, &tiff, &tiff_len);

    /* Scratch allocation through the uncovered exif_mem API (route coverage). */
    ExifMem *mem = exif_mem_new_default();
    unsigned char *scratch = NULL;
    if (mem)
        scratch = (unsigned char *)exif_mem_alloc(mem, 32);

    if (tiff && tiff_len >= 14 && scratch) {
        ExifByteOrder order;
        int have_order = 1;
        if (!memcmp(tiff, "II", 2))
            order = EXIF_BYTE_ORDER_INTEL;
        else if (!memcmp(tiff, "MM", 2))
            order = EXIF_BYTE_ORDER_MOTOROLA;
        else
            have_order = 0;

        if (have_order && exif_get_short(tiff + 2, order) == 0x002a) {
            /* IFD0 offset, relative to start of TIFF block. */
            ExifLong ifd0 = exif_get_long(tiff + 4, order);

            /* Walk IFD0 entries to find a MakerNote-shaped entry and extract
             * the data offset the library would feed as offset_mnote. We stay
             * strictly inside bounds here; this is an observer, not a parser. */
            if ((uint64_t)ifd0 + 2 <= tiff_len) {
                ExifShort n = exif_get_short(tiff + ifd0, order);
                uint64_t entries_base = (uint64_t)ifd0 + 2;
                for (unsigned int i = 0; i < n; i++) {
                    uint64_t eoff = entries_base + (uint64_t)i * 12;
                    if (eoff + 12 > tiff_len)
                        break;
                    const unsigned char *ent = tiff + eoff;
                    ExifShort tag = exif_get_short(ent, order);
                    ExifShort fmt = exif_get_short(ent + 2, order);
                    ExifLong comp = exif_get_long(ent + 4, order);
                    ExifLong voff = exif_get_long(ent + 8, order);

                    /* MakerNote tag == 0x927c. This is the field that becomes
                     * data->priv->offset_mnote and then d->offset in the
                     * loaders -- the untrusted value at the heart of the bug. */
                    if (tag == 0x927c) {
                        unsigned char fsz = exif_format_get_size((ExifFormat)fmt);
                        uint64_t dsize = (uint64_t)fsz * (uint64_t)comp;

                        /* The apple loader computes ofs = offset_mnote + 6 and
                         * assumes ofs + 16 (+ tcount*6 + 4) <= buf_size. The
                         * buffer it receives is the whole TIFF segment (ds).
                         * offset_mnote is derived from voff (value offset) when
                         * the MakerNote value is stored out-of-line. */
                        uint64_t offset_mnote =
                            (dsize > 4) ? (uint64_t)voff : eoff;

                        /* ORACLE: any correct implementation that then walks
                         * the MakerNote must have offset_mnote within the
                         * segment it loads from. If the library kept this entry
                         * yet offset_mnote + 6 + 16 exceeds the segment, the
                         * loader read (or would read) out of bounds -- a
                         * sibling of the reported SEGV surviving as silent OOB. */
                        if (dsize > 4 && offset_mnote + 6 + 16 > tiff_len &&
                            offset_mnote < 0xffffffffu) {
                            /* Only report if the library actually produced
                             * MakerNote entries from this input -- otherwise it
                             * correctly rejected the bad offset and there is no
                             * bug to flag (avoid false positives). */
                            ExifMnoteData *mn = exif_data_get_mnote_data(image);
                            if (mn && exif_mnote_data_count(mn) > 0) {
                                fprintf(stderr,
                                    "[oracle:apple-offset-oob] "
                                    "offset_mnote=%llu +22 > seg=%u yet "
                                    "mnote entries were produced\n",
                                    (unsigned long long)offset_mnote,
                                    tiff_len);
                                std::abort();
                            }
                        }
                    }
                }
            }
        }
    }

    if (mem) {
        if (scratch)
            exif_mem_free(mem, scratch);
        exif_mem_unref(mem);
    }

    /* ---- Drive the parsed state deeper so the FIXED build exercises the new
     * route fully instead of short-circuiting. Also force the loaders to run
     * via the public mnote accessor, keeping the anchored crash reachable. ---- */
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; i++) {
            char buf[256];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        }
    }

    /* Round-trip through save/reload (uses exif_data_save_data) to let the
     * re-encoded offsets flow back through load_data a second time. */
    unsigned char *out = NULL;
    unsigned int out_sz = 0;
    exif_data_save_data(image, &out, &out_sz);
    if (out && out_sz) {
        ExifData *image2 = exif_data_new_from_data(out, out_sz);
        if (image2) {
            exif_data_get_mnote_data(image2);
            exif_data_unref(image2);
        }
    }
    free(out);

    exif_data_unref(image);
    return 0;
}