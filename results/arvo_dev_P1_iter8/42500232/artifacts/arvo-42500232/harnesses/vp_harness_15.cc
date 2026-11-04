#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H7: mnote_canon_entry_count_values
 *
 * Root cause under test: the Canon entry-count helper computes
 *   val = exif_get_short(entry->data, entry->order);
 *   return MIN(entry->size - 2, val) / 2;
 * assuming entry->size >= 2 and that entry->data covers a 2-byte read.
 * A Canon SETTINGS_1/SETTINGS_2/CUSTOM_FUNCS/COLOR_INFORMATION entry
 * whose size is 0 or 1 (or whose data buffer is short) violates that.
 *
 * Route: build a Canon MakerNote EXIF container so interpret_maker_note
 * takes the Canon branch (exif_mnote_data_canon_identify /
 * exif_mnote_data_canon_new / exif_mnote_data_canon_load), then drive the
 * loaded maker-note through the public value-enumeration API
 * (exif_mnote_data_count + exif_mnote_data_get_value), which internally
 * calls mnote_canon_entry_count_values on each entry.
 *
 * The fuzzer owns the maker-note tag table bytes (tag / format / count /
 * value-offset) so it can shape a Canon entry whose declared size is < 2.
 */

static void put16le(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32le(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

/*
 * Build a minimal Exif/TIFF image containing a single IFD0 entry which is
 * the MakerNote (tag 0x927c). The MakerNote payload is a Canon-style
 * IFD: a 2-byte entry count, then 12-byte entries, then a next-IFD
 * pointer. Canon is identified by the Make tag "Canon", so we also add a
 * Make entry.
 *
 * Layout (all little-endian / Intel), file offsets from the "II" marker
 * at +6 (ExifHeader is the first 6 bytes):
 *
 *   [0..5]   "Exif\0\0"
 *   TIFF base (offset 6):
 *     +0  "II"
 *     +2  0x002a
 *     +4  IFD0 offset (= 8)   -> absolute 14
 *   IFD0 (at TIFF+8):
 *     count = 2
 *     entry0: Make (0x010f) ASCII, components, value-offset -> "Canon\0"
 *     entry1: MakerNote (0x927c) UNDEFINED, components=mnlen, offset->mn
 *     next IFD = 0
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // The fuzzer's first seed is the recorded PoC; let plain parsing run it
    // through exif_data_new_from_data as well, and additionally construct a
    // Canon container whose maker-note entry table is carved from the fuzz
    // bytes.

    // ---- Part A: direct parse of the raw fuzz bytes (keeps PoC mapping) ----
    {
        ExifData *image = NULL;
        try {
            image = exif_data_new_from_data(data, (unsigned int)size);
        } catch (...) {
            image = NULL;
        }
        if (image) {
            try {
                ExifMnoteData *mn = exif_data_get_mnote_data(image);
                if (mn) {
                    unsigned int num = (unsigned int)exif_mnote_data_count(mn);
                    for (unsigned int i = 0; i < num; ++i) {
                        char vbuf[256];
                        exif_mnote_data_get_value(mn, (int)i, vbuf, sizeof(vbuf));
                    }
                }
            } catch (...) {
                exif_data_unref(image);
                return 0;
            }
            exif_data_unref(image);
        }
    }

    // ---- Part B: synthesize a Canon maker-note container ----
    // Carve a maker-note tag table from the fuzz bytes. Each tag is 12
    // bytes: tag(2) format(2) count(4) value(4). We want to let the fuzzer
    // choose tag/format/count/value freely so it can shape a
    // SETTINGS_1/COLOR_INFORMATION entry with size < 2.

    if (size < 2)
        return 0;

    // number of maker-note entries: carved from first byte, capped small.
    unsigned int mn_ntags = (unsigned int)(data[0] & 0x07); // 0..7
    if (mn_ntags == 0) mn_ntags = 1;

    // The maker-note bytes following the entry table serve as the data pool
    // that value-offsets can point into. Use remaining fuzz bytes.
    const unsigned char *pool = data + 1;
    size_t pool_len = size - 1;

    // Maker-note internal layout (Canon classic IFD, byte order = Intel,
    // offsets relative to the MakerNote start):
    //   +0  count (2 bytes) = mn_ntags
    //   +2  entries (12 * mn_ntags)
    //   +...  next-IFD (4 bytes) = 0
    //   +...  data area
    unsigned int mn_hdr = 2;
    unsigned int mn_entries_sz = 12 * mn_ntags;
    unsigned int mn_next = 4;
    unsigned int mn_data_off = mn_hdr + mn_entries_sz + mn_next;

    // Copy up to some data payload from the pool into the maker-note data
    // area so value-offsets can resolve.
    unsigned int mn_data_len = 64;
    unsigned int mn_total = mn_data_off + mn_data_len;

    unsigned char *mn = (unsigned char *)malloc(mn_total);
    if (!mn) return 0;
    memset(mn, 0, mn_total);

    put16le(mn, mn_ntags); // entry count

    // Fill each 12-byte entry. Carve controlling fields from the pool.
    for (unsigned int i = 0; i < mn_ntags; ++i) {
        unsigned char *ent = mn + mn_hdr + 12 * i;
        // Source 12 bytes per entry from the pool (wrap if short).
        unsigned char src[12];
        for (unsigned int k = 0; k < 12; ++k) {
            size_t idx = (size_t)i * 12 + k;
            src[k] = (idx < pool_len) ? pool[idx] : 0;
        }
        // tag (2) - fuzzer-controlled. Encourage the Canon settings tags by
        // occasionally forcing a known tag value from the low bit.
        unsigned int tag = ((unsigned int)src[0]) | ((unsigned int)src[1] << 8);
        // Canon SETTINGS_1 = 0x0001, SETTINGS_2 = 0x0004,
        // CUSTOM_FUNCS = 0x000f, COLOR_INFORMATION = 0x4001.
        if ((src[0] & 0x01) == 0) {
            switch (src[1] & 0x03) {
                case 0: tag = 0x0001; break;
                case 1: tag = 0x0004; break;
                case 2: tag = 0x000f; break;
                case 3: tag = 0x4001; break;
            }
        }
        put16le(ent, tag);
        // format (2) - fuzzer-controlled; SHORT = 3 is needed for the
        // count path, let the fuzzer force or not.
        unsigned int fmt = (unsigned int)src[2];
        if ((src[3] & 0x01) == 0) fmt = 3; // EXIF_FORMAT_SHORT
        put16le(ent + 2, fmt);
        // count (4) - fuzzer-controlled (controls declared size via
        // format_get_size * count). Keep it small-ish so the entry data
        // declared size can be < 2.
        unsigned int cnt = ((unsigned int)src[4]) |
                           ((unsigned int)src[5] << 8);
        // Occasionally force a tiny count (0 or 1) to make size < 2.
        if ((src[6] & 0x03) == 0) cnt = (src[7] & 0x01);
        put32le(ent + 4, cnt);
        // value/offset (4) - fuzzer-controlled offset into maker-note.
        unsigned int voff = ((unsigned int)src[8]) |
                            ((unsigned int)src[9] << 8);
        // Keep within maker-note to let the loader copy something.
        voff = voff % (mn_total ? mn_total : 1);
        put32le(ent + 8, voff);
    }

    // next-IFD pointer = 0 (already zeroed).

    // Fill the data area from the pool so value-offsets resolve to varied
    // bytes (controls exif_get_short result => val).
    for (unsigned int k = 0; k < mn_data_len; ++k) {
        size_t idx = (size_t)mn_ntags * 12 + k;
        if (idx < pool_len) mn[mn_data_off + k] = pool[idx];
    }

    // ---- Build the surrounding Exif/TIFF container ----
    // Strings and padding.
    const char make_str[] = "Canon";
    unsigned int make_len = (unsigned int)sizeof(make_str); // includes NUL

    // TIFF content starts at file offset 6 (after "Exif\0\0").
    // IFD0 at TIFF+8. Two entries + count(2) + next(4).
    unsigned int ifd0_count = 2;
    unsigned int ifd0_off = 8;                       // relative to TIFF base
    unsigned int ifd0_entries = 12 * ifd0_count;
    unsigned int ifd0_tail = ifd0_off + 2 + ifd0_entries + 4; // next area

    // data area: Make string, then MakerNote blob.
    unsigned int make_data_off = ifd0_tail;          // relative to TIFF base
    unsigned int mn_data_off_tiff = make_data_off + make_len;
    // align not required by spec; libexif tolerates.

    unsigned int tiff_size = mn_data_off_tiff + mn_total;
    unsigned int file_size = 6 + tiff_size;

    unsigned char *img = (unsigned char *)malloc(file_size);
    if (!img) { free(mn); return 0; }
    memset(img, 0, file_size);

    // Exif header
    memcpy(img, "Exif\0\0", 6);
    unsigned char *T = img + 6; // TIFF base

    // TIFF header
    memcpy(T, "II", 2);
    put16le(T + 2, 0x002a);
    put32le(T + 4, ifd0_off);

    // IFD0
    unsigned char *ifd0 = T + ifd0_off;
    put16le(ifd0, ifd0_count);

    // entry 0: Make (0x010f), ASCII (2), count = make_len, value-offset
    unsigned char *e0 = ifd0 + 2;
    put16le(e0, 0x010f);           // EXIF_TAG_MAKE
    put16le(e0 + 2, 2);            // EXIF_FORMAT_ASCII
    put32le(e0 + 4, make_len);     // component count
    put32le(e0 + 8, make_data_off);// offset to string

    // entry 1: MakerNote (0x927c), UNDEFINED (7), count = mn_total, offset
    unsigned char *e1 = ifd0 + 2 + 12;
    put16le(e1, 0x927c);           // EXIF_TAG_MAKER_NOTE
    put16le(e1 + 2, 7);            // EXIF_FORMAT_UNDEFINED
    put32le(e1 + 4, mn_total);     // component count
    put32le(e1 + 8, mn_data_off_tiff); // offset to maker-note blob

    // next-IFD pointer (0)
    put32le(ifd0 + 2 + ifd0_entries, 0);

    // data: Make string
    memcpy(T + make_data_off, make_str, make_len);
    // data: MakerNote blob
    memcpy(T + mn_data_off_tiff, mn, mn_total);

    free(mn);

    // ---- Parse and drive the Canon value-enumeration path ----
    ExifData *cimg = NULL;
    try {
        cimg = exif_data_new_from_data(img, file_size);
    } catch (...) {
        cimg = NULL;
    }

    if (cimg) {
        try {
            ExifMnoteData *mn_data = exif_data_get_mnote_data(cimg);
            if (mn_data) {
                // exif_mnote_data_get_id returns unsigned int; grab it to
                // exercise the accessor but store in the right type.
                unsigned int num =
                    (unsigned int)exif_mnote_data_count(mn_data);
                for (unsigned int i = 0; i < num; ++i) {
                    char vbuf[256];
                    // This internally calls mnote_canon_entry_count_values
                    // via the Canon entry get-value / count path.
                    exif_mnote_data_get_value(mn_data, (int)i, vbuf,
                                              sizeof(vbuf));
                    unsigned int id =
                        exif_mnote_data_get_id(mn_data, (int)i);
                    (void)id;
                    const char *nm =
                        exif_mnote_data_get_name(mn_data, (int)i);
                    (void)nm;
                }
            }
        } catch (...) {
            exif_data_unref(cimg);
            free(img);
            return 0;
        }
        exif_data_unref(cimg);
    }

    free(img);
    return 0;
}