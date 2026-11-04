#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/*
 * H7 route: mnote_canon_entry_count_values.
 *
 * The anchored crash (exif_get_sshort overflow) is reached through
 * exif_data_new_from_data with the PoC. We keep that exact byte-to-API
 * mapping so the recorded PoC is still a valid seed.
 *
 * NEW ROUTE: we open a second public entry point that no accepted harness
 * uses: the streaming ExifLoader (exif_loader_write / exif_loader_get_data),
 * feeding a *copy* of the same bytes through the loader state machine so the
 * same unchecked maker-note offset flows in via a different public entry
 * point. After each load we drive the resulting MakerNote entries through
 * the entry-enumeration / value-stringification path (count + get_value),
 * which for Canon entries reaches mnote_canon_entry_count_values and its
 * exif_get_short(entry->data) read with only a MIN(entry->size-2, val)
 * guard.
 *
 * We also splice a synthetic Canon-flavoured EXIF container from the fuzz
 * bytes so the fuzzer starts inside the Canon dialect for the enumeration
 * site, in addition to the Apple PoC path.
 */

/* Enumerate every MakerNote entry and stringify it. For Canon entries this
   reaches mnote_canon_entry_count_values via the public value getter. */
static void enumerate_mnote(ExifData *data) {
    if (!data) return;
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (!mn) return;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
        /* get_id / get_name exercise the per-entry metadata path */
        (void) exif_mnote_data_get_id(mn, i);
        (void) exif_mnote_data_get_name(mn, i);
        (void) exif_mnote_data_get_title(mn, i);
        (void) exif_mnote_data_get_description(mn, i);

        char buf[64];
        /* This drives the entry value stringification, which for Canon
           entries calls mnote_canon_entry_count_values /
           mnote_canon_entry_get_value with attacker-controlled size/tag. */
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));

        /* A very small output buffer stresses the size assumptions on the
           same getter along a slightly different boundary. */
        char tiny[2];
        exif_mnote_data_get_value(mn, i, tiny, sizeof(tiny));
    }
}

/* Route A: the generic maker-note parse via exif_data_new_from_data,
   preserving the reference harness's byte-to-API mapping (the PoC seed). */
static void route_direct(const uint8_t *data, size_t size) {
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
        exif_data_get_mnote_data(image);
        enumerate_mnote(image);
        exif_data_unref(image);
    }
}

/* Route B: the streaming loader entry point (exif_loader_write /
   exif_loader_get_data), which no accepted harness drives into this region.
   The loader owns the ExifData it returns until we unref the loader, so we
   do not unref the returned data separately. */
static void route_loader(const uint8_t *data, size_t size) {
    ExifLoader *loader = exif_loader_new();
    if (!loader) return;

    /* Feed the bytes through the state machine in one shot. */
    exif_loader_write(loader, const_cast<unsigned char *>(data),
                      (unsigned int) size);

    ExifData *ld = exif_loader_get_data(loader);
    if (ld) {
        exif_data_get_mnote_data(ld);
        enumerate_mnote(ld);
        exif_data_unref(ld);
    }
    exif_loader_unref(loader);
}

/* Build a synthetic Canon-flavoured EXIF container so the fuzzer starts
   inside the Canon dialect for the entry-enumeration site. We emit a fixed
   TIFF/EXIF header and a single IFD0 entry for the MakerNote tag, and let
   the fuzz bytes own the maker-note body (offset, counts, entry sizes). */
static void route_canon(const uint8_t *data, size_t size) {
    /* Need some bytes for the maker-note body. */
    if (size < 8) return;

    /* Fixed EXIF + TIFF (Intel) header. */
    static const unsigned char hdr[] = {
        'E','x','i','f', 0x00, 0x00,          /* EXIF marker */
        'I','I', 0x2a, 0x00,                  /* TIFF little-endian, 0x002a */
        0x08, 0x00, 0x00, 0x00                /* IFD0 at offset 8 */
    };

    /* IFD0: 1 entry. Entry = MakerNote (0x927c), format UNDEFINED (7),
       count = body_len, value-offset -> points past the IFD. */
    const unsigned int body_len = (unsigned int) (size);
    /* Place the maker-note body right after IFD0.
       IFD0 layout inside TIFF (relative to 'II'):
         off 0: number of entries (2)
         off 2: entry (12 bytes)
         off 14: next-IFD offset (4)
         off 18: maker-note body
       TIFF starts at offset 6 in the whole buffer. */
    const unsigned int tiff_base = 6;
    const unsigned int mn_tiff_off = 18;          /* relative to TIFF start */
    const unsigned int total =
        tiff_base + mn_tiff_off + body_len;

    unsigned char *buf = (unsigned char *) malloc(total);
    if (!buf) return;
    memset(buf, 0, total);

    memcpy(buf, hdr, sizeof(hdr));

    unsigned char *tiff = buf + tiff_base;
    /* number of entries */
    tiff[0] = 0x01; tiff[1] = 0x00;
    /* entry */
    unsigned char *e = tiff + 2;
    e[0] = 0x7c; e[1] = 0x92;                      /* tag 0x927c MakerNote */
    e[2] = 0x07; e[3] = 0x00;                      /* format UNDEFINED */
    /* count = body_len */
    e[4] = (unsigned char)(body_len & 0xff);
    e[5] = (unsigned char)((body_len >> 8) & 0xff);
    e[6] = (unsigned char)((body_len >> 16) & 0xff);
    e[7] = (unsigned char)((body_len >> 24) & 0xff);
    /* value offset -> mn_tiff_off (relative to TIFF start) */
    e[8]  = (unsigned char)(mn_tiff_off & 0xff);
    e[9]  = (unsigned char)((mn_tiff_off >> 8) & 0xff);
    e[10] = (unsigned char)((mn_tiff_off >> 16) & 0xff);
    e[11] = (unsigned char)((mn_tiff_off >> 24) & 0xff);
    /* next-IFD offset = 0 */

    /* maker-note body owned by the fuzzer */
    memcpy(buf + tiff_base + mn_tiff_off, data, size);

    ExifData *image = exif_data_new_from_data(buf, total);
    if (image) {
        exif_data_get_mnote_data(image);
        enumerate_mnote(image);
        exif_data_unref(image);
    }
    free(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    /* Anchor: feed the PoC bytes to the same API the reference harness uses,
       with the same mapping, so the recorded PoC still triggers. */
    route_direct(data, size);

    /* New route B: streaming loader public entry point. */
    route_loader(data, size);

    /* New route C: synthetic Canon container to steer the enumeration /
       count-values site with attacker-controlled entry size/tag. */
    route_canon(data, size);

    return 0;
}