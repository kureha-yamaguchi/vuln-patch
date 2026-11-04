#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Drive the Canon maker-note value interpretation path (mnote_canon_entry_*),
 * which reaches mnote_canon_entry_count_values -> exif_get_short(entry->data).
 * We build a Canon-dialect EXIF container in-harness so the Canon loader
 * produces SETTINGS_1 / COLOR_INFORMATION entries whose data/size are carved
 * from the fuzz bytes, then exercise the public value getters. */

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

/* Walk all maker-note entries and interpret them through the public API.
 * For Canon this routes into mnote_canon_entry_get_value /
 * mnote_canon_entry_count_values. We request values into buffers of
 * several sizes to exercise the length-dependent branches. */
static void interpret_mnote(ExifData *ed) {
    if (!ed) return;
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (!mn) return;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
        /* These call into the vendor entry interpreter, which for Canon
         * invokes mnote_canon_entry_count_values on entry->data. */
        exif_mnote_data_get_id(mn, i);
        exif_mnote_data_get_name(mn, i);
        exif_mnote_data_get_title(mn, i);
        exif_mnote_data_get_description(mn, i);

        char big[1024];
        exif_mnote_data_get_value(mn, i, big, sizeof(big));
        /* Smaller destination buffers stress MIN(size-2,val)/2 formatting. */
        char small1[4];
        exif_mnote_data_get_value(mn, i, small1, sizeof(small1));
        char small2[1];
        exif_mnote_data_get_value(mn, i, small2, sizeof(small2));
    }
}

/* Build a minimal EXIF blob whose IFD0 contains:
 *  - a Make tag ("Canon") so the Canon identifier accepts the maker note
 *  - a MakerNote tag holding a raw Canon-style IFD (tag count + entries),
 *    with the SETTINGS_1 / COLOR_INFORMATION tags of format SHORT.
 * The per-entry count and the data bytes are carved from the fuzz input so
 * the Canon loader may under-allocate / short-size entry->data and the
 * post-load count/value path over-reads. */
static void run_canon_builder(const uint8_t *data, size_t size) {
    if (size < 8) return;

    /* Carve controlling fields from the fuzz bytes. */
    unsigned int mn_tagcount = (data[0] | (data[1] << 8)) & 0xff;  /* bounded entry count */
    if (mn_tagcount == 0) mn_tagcount = 1;
    if (mn_tagcount > 64) mn_tagcount = 64;

    /* Carve declared component count for a SHORT entry (drives entry->size). */
    unsigned int comp = (data[2] | (data[3] << 8));  /* attacker-controlled, no clamp beyond 16-bit */

    /* The maker-note payload body = remaining fuzz bytes, spliced in. */
    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    /* Construct the MakerNote tag value: a Canon-flavoured IFD.
     * Canon maker note = little-endian IFD with no signature header:
     *   [2 bytes: entry count]
     *   entry count * 12 bytes entries
     *   [4 bytes: next IFD offset]
     * followed by value data. Offsets inside the maker note are relative to
     * the start of the TIFF header (we keep offsets small so some land
     * in-bounds and some, when comp is large, do not). */
    unsigned char mnote[768];
    memset(mnote, 0, sizeof(mnote));
    unsigned int mi = 0;

    unsigned int ndir = mn_tagcount;
    if (2u + ndir * 12u + 4u + 32u > sizeof(mnote)) {
        ndir = (unsigned int)((sizeof(mnote) - 2 - 4 - 32) / 12);
        if (ndir == 0) ndir = 1;
    }

    /* We place the maker-note IFD; the value area for SHORT arrays follows. */
    put16le(mnote + mi, ndir);
    mi += 2;

    unsigned int value_area = 2 + ndir * 12 + 4;
    unsigned int value_cursor = value_area;

    /* Canon tags we want to hit the count_values branch for. */
    static const unsigned int kTags[] = {
        0x0001, /* SETTINGS_1 */
        0x0004, /* SETTINGS_2 */
        0x000f, /* CUSTOM_FUNCS */
        0x4001, /* COLOR_INFORMATION */
    };

    for (unsigned int e = 0; e < ndir; ++e) {
        unsigned char *ent = mnote + 2 + e * 12;
        unsigned int tag = kTags[e % (sizeof(kTags) / sizeof(kTags[0]))];
        unsigned int format = 3; /* EXIF_FORMAT_SHORT */
        /* component count: attacker controlled; combine with per-entry nudge */
        unsigned int c = comp + e;
        if (c == 0) c = 1;
        unsigned int bytes = c * 2; /* SHORT size */

        put16le(ent + 0, tag);
        put16le(ent + 2, format);
        put32le(ent + 4, c);

        if (bytes <= 4) {
            /* Inline value; copy from payload. */
            for (unsigned int k = 0; k < bytes && k < 4 && k < payload_len; ++k)
                ent[8 + k] = payload[k];
        } else {
            /* Value stored at an offset. Offset is relative to TIFF header
             * start. The maker note will be the value of the MakerNote tag,
             * and its data is loaded as a standalone buffer by the Canon
             * loader; the loader uses the offset we hand it. Keep offset
             * referencing within the mnote area where possible, but allow
             * it to point past the end of actually-written data so the
             * post-load entry->size can exceed real bytes. */
            unsigned int off = value_cursor;
            put32le(ent + 8, off);
            /* splice some payload bytes into the value area (bounded) */
            for (unsigned int k = 0; k < bytes && (value_cursor + k) < sizeof(mnote)
                                       && k < payload_len; ++k) {
                mnote[value_cursor + k] = payload[k % (payload_len ? payload_len : 1)];
            }
            value_cursor += bytes;
            if (value_cursor > sizeof(mnote)) value_cursor = sizeof(mnote);
        }
    }

    unsigned int mnote_total = value_cursor;
    if (mnote_total < value_area) mnote_total = value_area;
    if (mnote_total > sizeof(mnote)) mnote_total = (unsigned int)sizeof(mnote);

    /* Now assemble the full EXIF container holding IFD0 with Make + MakerNote.
     *  "Exif\0\0" header, TIFF header (II, 0x2a, IFD0 offset=8),
     *  IFD0: 2 entries (Make, MakerNote) + next-IFD offset. */
    const char *make = "Canon\0";
    unsigned int make_len = 6;

    unsigned char out[2048];
    memset(out, 0, sizeof(out));
    unsigned int oi = 0;

    /* EXIF application marker header (as expected by exif_data_load_data). */
    memcpy(out + oi, "Exif\0\0", 6);
    oi += 6;

    unsigned int tiff_start = oi;
    memcpy(out + oi, "II", 2);        oi += 2;
    put16le(out + oi, 0x002a);        oi += 2;
    put32le(out + oi, 8);             oi += 4;  /* IFD0 at offset 8 from TIFF start */

    /* IFD0 begins at tiff_start + 8 */
    unsigned int ifd0 = tiff_start + 8;
    unsigned int nent = 2;
    /* layout: [count:2][entry0:12][entry1:12][next:4][value area...] */
    unsigned int ifd0_body = ifd0;
    unsigned int value_region = ifd0_body + 2 + nent * 12 + 4;

    /* ensure cursor matches value_region */
    oi = value_region;

    /* Make value (ASCII, format 2), fits >4 so store at offset. */
    unsigned int make_off = oi - tiff_start;
    if (oi + make_len <= sizeof(out)) {
        memcpy(out + oi, make, make_len);
        oi += make_len;
    }

    /* MakerNote value (format 7 UNDEFINED), store at offset. */
    unsigned int mnote_off = oi - tiff_start;
    if (oi + mnote_total <= sizeof(out)) {
        memcpy(out + oi, mnote, mnote_total);
        oi += mnote_total;
    } else {
        return;
    }

    /* Fill IFD0 entries. */
    unsigned char *ifd = out + ifd0_body;
    put16le(ifd + 0, nent);

    /* entry0: Make (tag 0x010f, format ASCII=2) */
    unsigned char *e0 = ifd + 2;
    put16le(e0 + 0, 0x010f);
    put16le(e0 + 2, 2);
    put32le(e0 + 4, make_len);
    put32le(e0 + 8, make_off);

    /* entry1: MakerNote (tag 0x927c, format UNDEFINED=7) */
    unsigned char *e1 = ifd + 2 + 12;
    put16le(e1 + 0, 0x927c);
    put16le(e1 + 2, 7);
    put32le(e1 + 4, mnote_total);
    put32le(e1 + 8, mnote_off);

    /* next IFD offset = 0 */
    put32le(ifd + 2 + nent * 12, 0);

    unsigned int out_total = oi;

    /* Parse through the public entry point. */
    ExifData *ed = exif_data_new_from_data(out, out_total);
    if (ed) {
        /* Drive the Canon value interpreter (count_values etc.). */
        interpret_mnote(ed);

        /* Oracle: count returned by the maker-note layer must be consistent
         * with iterating that many entries without the library itself
         * reporting more entries than it will serve. This is a weak but
         * real invariant: get_value on index i must be callable for all
         * i < count without count changing underneath. */
        ExifMnoteData *mn = exif_data_get_mnote_data(ed);
        if (mn) {
            int c1 = exif_mnote_data_count(mn);
            int c2 = exif_mnote_data_count(mn);
            if (c1 != c2) {
                fprintf(stderr,
                        "[oracle:mnote-count-unstable] %d != %d\n", c1, c2);
                std::abort();
            }
        }
        exif_data_unref(ed);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* ANCHOR: keep the reference harness's exact byte-to-API mapping so the
     * recorded PoC still drives the original path (Apple maker note). This
     * also lets the Apple loader run before our exploration. */
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
        exif_data_get_mnote_data(image);
        /* Drive the Canon/vendor value interpreter on whatever loaded. */
        interpret_mnote(image);
        exif_data_unref(image);
    }

    /* EXPLORE: build a Canon-dialect container from the same fuzz bytes and
     * drive mnote_canon_entry_get_value / mnote_canon_entry_count_values,
     * a route no accepted harness takes (public getters on a Canon maker
     * note whose entry->data/size are attacker-carved). */
    run_canon_builder(data, size);

    return 0;
}