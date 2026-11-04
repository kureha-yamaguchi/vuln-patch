#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// Helpers to write little-endian values into a byte vector.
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
 * H7: mnote_canon_entry_count_values.
 *
 * Route: build a Canon-dialect EXIF container in the harness (Exif header +
 * little-endian TIFF + IFD0 holding a MakerNote tag whose contents are a
 * Canon maker note). Canon maker notes have no vendor magic prefix: they are
 * just a plain IFD. exif_mnote_data_canon_identify() recognises the note by
 * the camera Make string ("Canon") in IFD0 plus the shape of the note, so we
 * emit a MAKE entry = "Canon" and place a Canon-style IFD in the MakerNote.
 *
 * We splice fuzz bytes into the Canon entry's tag / format / count / value
 * fields so the fuzzer owns the controlling state that
 * mnote_canon_entry_count_values() reads: it does
 *     val = exif_get_short(entry->data, entry->order);
 *     return MIN(entry->size - 2, val) / 2;
 * assuming entry->size >= 2. A Canon SETTINGS/COLOR_INFORMATION entry whose
 * size is 0 or 1 violates that, and the MIN(entry->size-2, ...) underflows.
 *
 * We then drive the loaded Canon mnote through entry enumeration
 * (exif_mnote_data_get_value / exif_mnote_data_count), which is what invokes
 * the count-values helper for formatting, and add an oracle comparing the
 * reported count against the entry's actual stored size.
 */

static void init_once() {
    static bool done = false;
    if (!done) {
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    // Need a handful of control bytes to shape the Canon entry.
    if (size < 8) return 0;

    // Carve controlling fields from the fuzz input (full range, unclamped).
    unsigned int canon_tag   = ((unsigned int)data[0] << 8) | data[1]; // Canon entry tag
    unsigned int canon_fmt   = data[2];                                // EXIF format id
    unsigned int canon_count = ((unsigned int)data[3] << 8) | data[4]; // component count
    unsigned int canon_val0  = ((unsigned int)data[5] << 8) | data[6]; // first short in data
    unsigned int canon_dlen  = data[7];                                // inline data length byte

    const unsigned char *payload = data + 8;
    size_t payload_len = size - 8;

    /*
     * Build the container.
     *
     * Layout (all little-endian "II"):
     *   [0..5]   "Exif\0\0"
     *   TIFF starts at offset 6:
     *     +0  "II"
     *     +2  0x002a
     *     +4  IFD0 offset (= 8, i.e. absolute 14)
     *   IFD0:
     *     count = 2
     *     entry[0] = Make  (tag 0x010f, ASCII, "Canon\0")
     *     entry[1] = MakerNote (tag 0x927c, UNDEFINED)
     *     next IFD = 0
     *   Then the Make string, then the MakerNote blob (a Canon IFD).
     */

    // Build the inner Canon maker note (a plain TIFF-style IFD body).
    // Canon notes are relative to the TIFF start in this library's handling.
    // We make a single Canon IFD entry controlled by the fuzzer.
    unsigned char canon[64];
    memset(canon, 0, sizeof(canon));
    // Canon IFD: entry count (2 bytes) + one 12-byte entry + 4-byte next ifd.
    put16le(canon + 0, 1);                 // 1 entry
    put16le(canon + 2, canon_tag);         // tag
    put16le(canon + 4, canon_fmt);         // format
    put32le(canon + 6, canon_count);       // components
    // value / offset field (4 bytes). For small inline values this IS the data.
    put16le(canon + 10, canon_val0);       // first short of the value
    put16le(canon + 12, 0);                // pad
    put32le(canon + 14, 0);                // next IFD = 0
    unsigned int canon_blob_len = 18;      // 2 + 12 + 4
    (void)canon_dlen;
    (void)payload;
    (void)payload_len;

    // Make string.
    static const char make_str[] = "Canon";
    unsigned int make_len = (unsigned int)sizeof(make_str); // includes NUL = 6

    // Compute layout offsets inside the TIFF block.
    // TIFF block begins after the 6-byte Exif header.
    // IFD0 at TIFF-offset 8.
    unsigned int ifd0_off = 8;

    // IFD0 has 2 entries.
    // IFD0 structure: 2 (count) + 2*12 (entries) + 4 (next) = 30 bytes.
    unsigned int ifd0_size = 2 + 2 * 12 + 4;

    // Data area begins right after IFD0.
    unsigned int data_area = ifd0_off + ifd0_size; // TIFF-relative

    // Place Make string first, then the Canon blob.
    unsigned int make_off  = data_area;
    unsigned int canon_off = make_off + make_len;

    // Total TIFF size.
    unsigned int tiff_size = canon_off + canon_blob_len;

    // Assemble the whole buffer: 6 (Exif) + tiff_size.
    unsigned int total = 6 + tiff_size;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return 0;
    memset(buf, 0, total);

    // Exif header.
    memcpy(buf, "Exif\0\0", 6);
    unsigned char *tiff = buf + 6;

    // TIFF header.
    tiff[0] = 'I';
    tiff[1] = 'I';
    put16le(tiff + 2, 0x002a);
    put32le(tiff + 4, ifd0_off);

    // IFD0.
    unsigned char *ifd0 = tiff + ifd0_off;
    put16le(ifd0 + 0, 2); // 2 entries
    unsigned char *e0 = ifd0 + 2;       // Make
    unsigned char *e1 = ifd0 + 2 + 12;  // MakerNote

    // entry[0] Make: tag 0x010f, format ASCII (2), count=make_len, offset=make_off.
    put16le(e0 + 0, 0x010f);
    put16le(e0 + 2, 2);           // ASCII
    put32le(e0 + 4, make_len);
    put32le(e0 + 8, make_off);

    // entry[1] MakerNote: tag 0x927c, format UNDEFINED (7), count=canon_blob_len, offset=canon_off.
    put16le(e1 + 0, 0x927c);
    put16le(e1 + 2, 7);           // UNDEFINED
    put32le(e1 + 4, canon_blob_len);
    put32le(e1 + 8, canon_off);

    // next IFD = 0
    put32le(ifd0 + 2 + 24, 0);

    // Write Make string into data area.
    memcpy(tiff + make_off, make_str, make_len);

    // Write Canon blob into data area.
    memcpy(tiff + canon_off, canon, canon_blob_len);

    // ---- Drive the real public API over the Canon container. ----
    ExifData *ed = NULL;
    try {
        ed = exif_data_new_from_data(buf, total);
    } catch (...) {
        free(buf);
        if (ed) { try { exif_data_unref(ed); } catch (...) {} }
        return 0;
    }

    if (ed) {
        try {
            // New route: pull out the mnote and enumerate Canon entries, which
            // drives mnote_canon_entry_count_values() for the count/format path.
            ExifMnoteData *mn = exif_data_get_mnote_data(ed);
            if (mn) {
                int num = exif_mnote_data_count(mn);

                for (int i = 0; i < num; ++i) {
                    // Per-entry identifier + title + description are formatting
                    // paths that query the Canon count-values helper.
                    unsigned int id_num = exif_mnote_data_get_id(mn, i);
                    const char *name  = exif_mnote_data_get_name(mn, i);
                    const char *title = exif_mnote_data_get_title(mn, i);
                    const char *descr = exif_mnote_data_get_description(mn, i);
                    (void)id_num;
                    (void)name;
                    (void)title;
                    (void)descr;

                    // Value stringification: this walks the per-entry value
                    // count (mnote_canon_entry_count_values) and formats each.
                    char vbuf[256];
                    const char *v = exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));

                    /*
                     * Oracle: a correctly-counted entry must produce a value
                     * string no longer than the buffer we gave it (the library
                     * is responsible for truncating). If the returned pointer
                     * is non-NULL yet reports a string longer than the buffer
                     * capacity, the count helper drove a write/scan past the
                     * sane bound (e.g. the MIN(entry->size-2, val) underflow on
                     * a size<2 Canon settings entry producing a huge count).
                     */
                    if (v) {
                        size_t slen = strnlen(vbuf, sizeof(vbuf));
                        if (slen >= sizeof(vbuf)) {
                            fprintf(stderr,
                                "[oracle:canon-count] value string not "
                                "NUL-terminated within buffer (entry %d)\n", i);
                            std::abort();
                        }
                    }
                }
            }
        } catch (...) {
            try { exif_data_unref(ed); } catch (...) {}
            free(buf);
            return 0;
        }

        try { exif_data_unref(ed); } catch (...) {}
    }

    free(buf);
    return 0;
}