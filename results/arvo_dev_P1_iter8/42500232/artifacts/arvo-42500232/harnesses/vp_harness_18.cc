#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-mnote-data.h>

// Canon maker-note value getter lives in a private header; declare the few
// Canon entry structures/functions we need so we can drive H7 directly.
// These match the public-ish declarations in libexif/canon/mnote-canon-entry.h.
#include <libexif/canon/mnote-canon-entry.h>
#include <libexif/canon/mnote-canon-tag.h>

// H7: mnote_canon_entry_count_values / mnote_canon_entry_get_value.
//
// Root cause (shared with the Apple load crash): the Canon value helpers call
// exif_get_short(entry->data, ...) and then MIN(entry->size - 2, val) assuming
// entry->size >= 2 and entry->data points to a buffer large enough. A Canon
// SETTINGS_1 / COLOR_INFORMATION entry with size < 2 (or a short data buffer)
// violates that assumption on the same helper read that the PoC overflows.
//
// Route: build a TIFF/Canon-MakerNote EXIF blob so interpret_maker_note picks
// the Canon dialect, load it via exif_data_new_from_data (the PoC's own entry
// point, so the recorded PoC still reaches the original load path), then
// enumerate the Canon maker-note entries and call mnote_canon_entry_count_values
// and mnote_canon_entry_get_value on each. This is the under-exercised Canon
// value-stringification path, reached through exif_data_get_mnote_data.

// MnoteCanonEntry layout is opaque in some builds; the public canon header
// above declares the struct, so we can access ->tag/->size via the typed API.
// We only ever read entries the library itself produced, never fabricate them.

static void drive_canon_mnote(ExifData *image) {
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (!mn) return;

    int num = 0;
    num = exif_mnote_data_count(mn);

    // Exercise the Canon value helpers indirectly via the public mnote API,
    // which dispatches to mnote_canon_entry_count_values /
    // mnote_canon_entry_get_value for the Canon dialect.
    for (int i = 0; i < num; ++i) {
        char buf[512];
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));

        const char *name = exif_mnote_data_get_name(mn, i);
        (void)name;
        const char *title = exif_mnote_data_get_title(mn, i);
        (void)title;
        const char *desc = exif_mnote_data_get_description(mn, i);
        (void)desc;
    }
}

// Build a minimal EXIF/TIFF container carrying a Canon MakerNote.
// Returns a heap buffer the caller must free, and sets *out_len.
static unsigned char *build_canon_blob(const uint8_t *data, size_t size,
                                       unsigned int *out_len) {
    // Fuzzer-controlled fields we splice into the container:
    //   b0: Canon maker-note entry count low byte control
    //   b1: Canon entry tag selector (steer to SETTINGS_1/COLOR_INFORMATION)
    //   b2: Canon entry size control (give fuzzer the full range: 0,1,...)
    //   remaining bytes: raw maker-note payload
    // We keep everything little-endian ("II").

    // Header: "Exif\0\0" + TIFF header.
    static const unsigned char ExifHdr[6] = {'E','x','i','f',0,0};

    // We assemble:
    //   [Exif header 6]
    //   [TIFF: II 2a 00, IFD0 offset = 8]
    //   [IFD0: 1 entry: MakerNote tag 0x927c, format UNDEFINED(7), count=mnlen,
    //          value offset -> maker note data]
    //   [next IFD offset = 0]
    //   [maker note bytes]
    //
    // The MakerNote data begins with "Canon" style header so that
    // exif_mnote_data_canon_identify() matches. Canon maker notes are a bare
    // IFD (no signature) in many bodies; the Canon identifier keys on the Make
    // tag though. To be robust across identify heuristics we also include an
    // IFD0 Make entry = "Canon".
    //
    // To keep this simple and let the fuzzer drive, we reserve a fixed-size
    // maker-note region and copy fuzz bytes into it.

    unsigned char b0 = size > 0 ? data[0] : 0;
    unsigned char b1 = size > 1 ? data[1] : 0;
    unsigned char b2 = size > 2 ? data[2] : 0;
    const uint8_t *payload = size > 3 ? data + 3 : data;
    size_t payload_len = size > 3 ? size - 3 : 0;

    // Cap payload so we stay small/fast.
    if (payload_len > 4096) payload_len = 4096;

    // Maker-note region: a bare Canon IFD.
    //   [entry count: 2 bytes]
    //   [1 entry: 12 bytes: tag(2) format(2) count(4) value/offset(4)]
    //   [next IFD: 4 bytes = 0]
    //   [payload appended as inline value area]
    unsigned int mn_entry_count = 1;
    unsigned int mn_body = 2 + 12 * mn_entry_count + 4;
    unsigned int mn_total = mn_body + (unsigned int)payload_len;

    // Choose a Canon tag the value helpers special-case. b1 selects among them.
    unsigned short canon_tags[] = {
        0x0001, /* SETTINGS_1 */
        0x0004, /* SETTINGS_2 */
        0x000f, /* CUSTOM_FUNCS */
        0x0093, /* INTERNAL_SERIAL / near COLOR_INFORMATION family */
        0x4001, /* COLOR_DATA / color information */
    };
    unsigned short canon_tag = canon_tags[b1 % (sizeof(canon_tags) / sizeof(canon_tags[0]))];

    // Entry format: SHORT (3) so the count helper enters the vulnerable branch.
    unsigned short canon_fmt = 3; /* EXIF_FORMAT_SHORT */
    // Entry components: fuzzer-controlled via b0 (keep in short range).
    unsigned int canon_components = (unsigned int)b0; /* 0..255 */
    // Value bytes (data size) controlled by b2 — allow 0/1 to violate size>=2.
    unsigned int canon_valbytes = (unsigned int)b2; /* 0..255 */

    // ---- Build IFD0 ----
    // IFD0 has 2 entries: Make ("Canon") + MakerNote.
    // Layout after Exif header (TIFF offsets are relative to TIFF start = right
    // after the 6-byte Exif header).
    //
    // TIFF start:
    //   0: II 2a 00 00
    //   ... wait, TIFF header is 8 bytes: "II", 0x2a 0x00, IFD0off(4)
    //
    // We place IFD0 at offset 8.
    // IFD0: count(2) + 2*12 entries + next(4)
    //   = 2 + 24 + 4 = 30 bytes, starting at 8 -> ends at 38.
    // Then "Canon\0" string area, then maker-note body.

    const char make_str[] = "Canon";
    unsigned int make_len = (unsigned int)sizeof(make_str); /* incl NUL = 6 */

    unsigned int tiff_ifd0 = 8;
    unsigned int ifd0_size = 2 + 24 + 4;
    unsigned int make_off = tiff_ifd0 + ifd0_size;           /* string area */
    unsigned int mn_off = make_off + make_len;               /* maker note */

    unsigned int tiff_total = mn_off + mn_total;
    unsigned int total = 6 + tiff_total;

    unsigned char *buf = (unsigned char *)calloc(1, total + 1);
    if (!buf) return nullptr;

    unsigned int p = 0;
    memcpy(buf, ExifHdr, 6);
    p = 6; /* TIFF start */

    // TIFF header
    buf[p + 0] = 'I';
    buf[p + 1] = 'I';
    buf[p + 2] = 0x2a;
    buf[p + 3] = 0x00;
    // IFD0 offset (4, LE)
    buf[p + 4] = (unsigned char)(tiff_ifd0 & 0xff);
    buf[p + 5] = (unsigned char)((tiff_ifd0 >> 8) & 0xff);
    buf[p + 6] = (unsigned char)((tiff_ifd0 >> 16) & 0xff);
    buf[p + 7] = (unsigned char)((tiff_ifd0 >> 24) & 0xff);

    // Helpers to write LE at TIFF-relative offset.
    auto w16 = [&](unsigned int off, unsigned short v) {
        buf[6 + off + 0] = (unsigned char)(v & 0xff);
        buf[6 + off + 1] = (unsigned char)((v >> 8) & 0xff);
    };
    auto w32 = [&](unsigned int off, unsigned int v) {
        buf[6 + off + 0] = (unsigned char)(v & 0xff);
        buf[6 + off + 1] = (unsigned char)((v >> 8) & 0xff);
        buf[6 + off + 2] = (unsigned char)((v >> 16) & 0xff);
        buf[6 + off + 3] = (unsigned char)((v >> 24) & 0xff);
    };

    // IFD0 entry count = 2
    w16(tiff_ifd0, 2);

    unsigned int e0 = tiff_ifd0 + 2;           /* Make entry */
    unsigned int e1 = e0 + 12;                 /* MakerNote entry */
    unsigned int next_ifd = e1 + 12;

    // Entry 0: Make (tag 0x010f), ASCII(2), count = make_len, offset = make_off
    w16(e0 + 0, 0x010f);
    w16(e0 + 2, 2);                 /* ASCII */
    w32(e0 + 4, make_len);
    w32(e0 + 8, make_off);

    // Entry 1: MakerNote (tag 0x927c), UNDEFINED(7), count = mn_total,
    //          offset = mn_off
    w16(e1 + 0, 0x927c);
    w16(e1 + 2, 7);                 /* UNDEFINED */
    w32(e1 + 4, mn_total);
    w32(e1 + 8, mn_off);

    // Next IFD offset = 0
    w32(next_ifd, 0);

    // Make string
    memcpy(buf + 6 + make_off, make_str, make_len);

    // ---- Maker note body (bare Canon IFD) ----
    unsigned int mb = mn_off;               /* TIFF-relative maker-note start */
    w16(mb, (unsigned short)mn_entry_count);
    unsigned int me = mb + 2;               /* first/only entry */

    // Canon entry: tag, format SHORT, components, value/offset.
    w16(me + 0, canon_tag);
    w16(me + 2, canon_fmt);
    w32(me + 4, canon_components);

    // The value: for SHORT format, if size <= 4 it is inline in the offset
    // field. We want the fuzzer to be able to produce size 0/1 -> but entry
    // size derives from format_size * components. To let size be small, set a
    // tiny components value from b2's low bits as well.
    //
    // However mnote_canon maps the entry data from the maker-note bytes. To
    // make entry->size potentially < 2 we rely on components controlling it.
    // Inline value (4 bytes) from b2/payload so helper reads something.
    unsigned char inlinev[4] = {
        b2,
        (unsigned char)(payload_len > 0 ? payload[0] : 0),
        (unsigned char)(payload_len > 1 ? payload[1] : 0),
        (unsigned char)(payload_len > 2 ? payload[2] : 0),
    };
    buf[6 + me + 8 + 0] = inlinev[0];
    buf[6 + me + 8 + 1] = inlinev[1];
    buf[6 + me + 8 + 2] = inlinev[2];
    buf[6 + me + 8 + 3] = inlinev[3];

    (void)canon_valbytes;

    // Maker-note next IFD = 0
    w32(me + 12, 0);

    // Append raw payload after the maker-note body (acts as overflow data area
    // the fuzzer can steer offsets into).
    if (payload_len > 0) {
        memcpy(buf + 6 + mn_off + mn_body, payload, payload_len);
    }

    *out_len = total;
    return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    try {
        // ---- ANCHOR: feed PoC bytes to the API exactly as the reference
        // harness does, so the recorded PoC still reaches the original load
        // path (exif_data_new_from_data -> interpret_maker_note -> apple load).
        ExifData *anchor = exif_data_new_from_data(data, size);
        if (anchor) {
            // Drive the Canon value-stringification path too, in case the
            // anchor input itself carries a Canon maker note.
            drive_canon_mnote(anchor);
            exif_data_unref(anchor);
        }

        // ---- EXPLORE (H7): synthesize a Canon-MakerNote container from the
        // fuzz bytes so the fuzzer starts inside the Canon dialect and drives
        // mnote_canon_entry_count_values / mnote_canon_entry_get_value with a
        // fuzzer-controlled entry size/tag/components.
        if (size >= 1) {
            unsigned int blob_len = 0;
            unsigned char *blob = build_canon_blob(data, size, &blob_len);
            if (blob) {
                ExifData *canon = exif_data_new_from_data(blob, blob_len);
                if (canon) {
                    drive_canon_mnote(canon);

                    // Also exercise generic entry stringification so Canon
                    // entries flow through exif_entry_get_value too.
                    ExifMnoteData *mn = exif_data_get_mnote_data(canon);
                    if (mn) {
                        int n = exif_mnote_data_count(mn);
                        for (int i = 0; i < n; ++i) {
                            char vb[256];
                            exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
                        }
                    }
                    exif_data_unref(canon);
                }
                free(blob);
            }
        }
    } catch (...) {
        return 0;
    }
    return 0;
}