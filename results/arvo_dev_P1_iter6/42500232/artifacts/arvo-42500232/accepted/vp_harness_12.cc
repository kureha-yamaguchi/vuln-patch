#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H8: mnote_pentax_entry_get_value value-extraction path.
 *
 * Root cause (shared with the Apple MakerNote crash): the MakerNote loaders
 * and the per-entry value formatters trust file-controlled lengths/offsets
 * and index into entry->data without verifying entry->size is large enough.
 * mnote_pentax_entry_get_value reads exif_get_short(entry->data) for SHORT
 * tags guarded only by CC on components, not on entry->size.
 *
 * Route: build a Pentax MakerNote container in the harness, splice fuzz
 * bytes into the IFD / MakerNote fields, parse it through the public
 * exif_data_new_from_data API, then drive the parsed MakerNote entries
 * through exif_mnote_data_get_value (which dispatches into
 * mnote_pentax_entry_get_value).
 *
 * To reach a NEW route (not the generic reference harness one) we also
 * feed the same crafted bytes through the exif_loader_* streaming API,
 * which is a distinct public entry point into exif_data_load_data ->
 * interpret_maker_note, before the final in-memory parse.
 */

/* EXIF application header: "Exif\0\0" */
static const unsigned char kExifHeader[6] = {'E','x','i','f',0,0};

/*
 * Build a minimal TIFF/EXIF blob that contains a MakerNote tag (0x927c)
 * whose payload begins with a Pentax signature so the Pentax loader is
 * selected.  The MakerNote payload bytes come straight from the fuzzer so
 * its mutations drive the per-entry format/components/size fields that the
 * value extractor trusts.
 *
 * Layout we emit (Intel byte order):
 *   [0..5]   "Exif\0\0"
 *   [6..7]   "II"
 *   [8..9]   0x2a 0x00
 *   [10..13] IFD0 offset = 8  (relative to byte 6)
 *   IFD0 at (6+8):
 *     count = 1
 *     entry: tag=0x927c (MakerNote), format=UNDEFINED(7),
 *            components=mnote_len, value-offset points to mnote payload
 *     next-IFD offset = 0
 *   MakerNote payload: "AOC\0" + MM/II + fuzz-controlled tail
 */
static size_t build_pentax_blob(const uint8_t *data, size_t size,
                                unsigned char *out, size_t out_cap) {
    /* Pentax "AOC" variant signature followed by a byte-order marker and
       a TIFF-style IFD.  We keep the signature fixed and let the fuzzer
       own everything after it. */
    static const unsigned char kAOC[] = {'A','O','C',0x00};

    size_t pos = 0;
    #define PUT8(b) do { if (pos >= out_cap) return 0; out[pos++] = (unsigned char)(b); } while (0)

    /* EXIF app header */
    for (int i = 0; i < 6; i++) PUT8(kExifHeader[i]);

    /* TIFF header (Intel) */
    PUT8('I'); PUT8('I');
    PUT8(0x2a); PUT8(0x00);
    /* IFD0 offset = 8 (from TIFF base at byte 6) */
    PUT8(0x08); PUT8(0x00); PUT8(0x00); PUT8(0x00);

    /* IFD0: 1 entry */
    PUT8(0x01); PUT8(0x00);

    /* MakerNote payload goes right after the IFD. Compute its offset.
       IFD base is at byte 6. Current IFD0 content:
         2 (count) + 12 (one entry) + 4 (next offset) = 18 bytes
       IFD0 started at file byte 6+8 = 14, so payload starts at
       file byte 14 + 18 = 32, i.e. TIFF-relative offset 32-6 = 26. */
    const unsigned int mnote_tiff_offset = 26;

    /* Build the MakerNote payload buffer first so we know its length. */
    unsigned char mnote[2048];
    size_t mlen = 0;
    for (size_t i = 0; i < sizeof(kAOC); i++) {
        if (mlen >= sizeof(mnote)) break;
        mnote[mlen++] = kAOC[i];
    }
    /* Byte-order marker for the inner MakerNote IFD + fuzz tail.
       Take the first fuzz byte to pick MM vs II, rest is raw. */
    size_t fi = 0;
    if (size > 0 && (data[0] & 1)) {
        if (mlen + 2 <= sizeof(mnote)) { mnote[mlen++] = 'M'; mnote[mlen++] = 'M'; }
    } else {
        if (mlen + 2 <= sizeof(mnote)) { mnote[mlen++] = 'I'; mnote[mlen++] = 'I'; }
    }
    if (size > 0) fi = 1;

    /* Splice remaining fuzz bytes as the Pentax inner IFD / entry data.
       This is where components/format/size fields that the value extractor
       trusts come from — give the fuzzer the whole range. */
    for (; fi < size && mlen < sizeof(mnote); fi++) {
        mnote[mlen++] = data[fi];
    }
    /* Ensure a minimum body so the loader progresses into entry parsing. */
    while (mlen < 32 && mlen < sizeof(mnote)) mnote[mlen++] = 0x00;

    unsigned int components = (unsigned int)mlen; /* UNDEFINED byte count */

    /* MakerNote IFD entry:
       tag=0x927c, format=7(UNDEFINED), count=components, offset=mnote_tiff_offset */
    PUT8(0x7c); PUT8(0x92);            /* tag */
    PUT8(0x07); PUT8(0x00);            /* format = UNDEFINED */
    PUT8(components & 0xff);
    PUT8((components >> 8) & 0xff);
    PUT8((components >> 16) & 0xff);
    PUT8((components >> 24) & 0xff);
    PUT8(mnote_tiff_offset & 0xff);
    PUT8((mnote_tiff_offset >> 8) & 0xff);
    PUT8((mnote_tiff_offset >> 16) & 0xff);
    PUT8((mnote_tiff_offset >> 24) & 0xff);

    /* Next IFD offset = 0 */
    PUT8(0x00); PUT8(0x00); PUT8(0x00); PUT8(0x00);

    /* Append the MakerNote payload. */
    for (size_t i = 0; i < mlen; i++) PUT8(mnote[i]);

    #undef PUT8
    return pos;
}

/* Drive a parsed ExifData's MakerNote entries through the Pentax value
   extraction path. exif_mnote_data_get_value ultimately dispatches into
   mnote_pentax_entry_get_value for a Pentax MakerNote. */
static void exercise_mnote_values(ExifData *ed) {
    if (!ed) return;
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (!mn) return;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; i++) {
        /* Metadata accessors – harmless, exercise the id/name/desc paths. */
        exif_mnote_data_get_id(mn, i);
        exif_mnote_data_get_name(mn, i);
        /* Use a deliberately small-ish buffer to let the extractor run its
           memset(val,0,maxlen)/snprintf path; the overflow of interest is
           on entry->data reads, not on val. */
        char buf[256];
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;

    unsigned char blob[4096];
    size_t blen = build_pentax_blob(data, size, blob, sizeof(blob));
    if (blen == 0) return 0;

    /* NEW ROUTE: feed the crafted blob through the streaming loader API
       (exif_loader_*), a distinct public entry point into
       exif_data_load_data -> interpret_maker_note, before the in-memory
       parse. This exercises exif_loader_get_data, which no accepted
       harness drives into the Pentax MakerNote region. */
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            /* Write in two chunks to exercise the incremental reassembly. */
            size_t half = blen / 2;
            if (half > 0)
                exif_loader_write(loader, blob, (unsigned int)half);
            exif_loader_write(loader, blob + half, (unsigned int)(blen - half));

            ExifData *led = exif_loader_get_data(loader);
            if (led) {
                exercise_mnote_values(led);
                exif_data_unref(led);
            }
            exif_loader_unref(loader);
        }
    }

    /* ANCHOR: the same bytes-to-API mapping as the reference harness, so the
       recorded PoC remains a valid seed; then drive the parsed MakerNote
       entries through the Pentax value extractor. */
    ExifData *ed = exif_data_new_from_data(blob, (unsigned int)blen);
    if (ed) {
        exercise_mnote_values(ed);
        exif_data_fix(ed);
        exif_data_unref(ed);
    }

    return 0;
}