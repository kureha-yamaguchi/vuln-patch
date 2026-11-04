#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H5 — Pentax/Casio MakerNote (AOC/QVC/v1 branch) sibling route.
 *
 * Root cause: vendor MakerNote loaders trust file-controlled tag counts and
 * per-entry offsets/sizes without validating them against buf_size, so
 * exif_get_short / exif_get_sshort reads past the buffer. The Apple PoC is the
 * recorded crash; here we build a Pentax/Casio-identified MakerNote container
 * so exif_mnote_data_pentax_load is driven with fuzzer-owned marker, order,
 * count and entry offsets.
 *
 * NEW ROUTE: we reach the region through the ExifLoader streaming API
 * (exif_loader_new / exif_loader_write / exif_loader_get_data) rather than
 * exif_data_new_from_data, and we drive a synthesized Pentax container in
 * addition to passing the raw fuzz bytes (which keeps the recorded PoC valid
 * as a seed for exif_loader_get_data -> exif_data_load_data).
 */

/* Minimal EXIF/TIFF scaffold with a Pentax/Casio MakerNote in IFD0 tag 0x927C.
 * The fuzzer owns the marker ('AOC\0' or 'QVC\0'), order bytes, tag count and
 * entry bytes inside the MakerNote region. */
static unsigned char *build_pentax_exif(const uint8_t *data, size_t size,
                                        unsigned int *out_len) {
    /* Layout (all offsets relative to start of TIFF header = after "Exif\0\0"):
     *   TIFF header       : 8 bytes  (order + 0x002a + IFD0 offset=8)
     *   IFD0              : count(2) + 1 entry(12) + next-IFD(4)
     *   MakerNote payload : the fuzzer-controlled Pentax blob
     */
    const char exif_hdr[6] = {'E', 'x', 'i', 'f', 0, 0};

    /* Carve order byte from fuzz input: even -> II, else MM. */
    int motorola = (size > 0) && (data[0] & 1);

    /* MakerNote payload: start with marker + order marker, then fuzz bytes. */
    /* The Pentax loader reads buf+datao where datao = 6 + n->offset. Since the
     * mnote entry data is placed in the IFD and n->offset is derived from the
     * MakerNote tag's value offset, we lay the payload so that the vendor magic
     * sits at the start of the MakerNote value. */

    /* Build the Pentax MakerNote value region from fuzz input. */
    /* First byte already consumed for order; use the next byte to choose the
     * variant marker. */
    const char *marker;
    size_t cursor = 1;
    unsigned int sel = (size > cursor) ? data[cursor] : 0;
    cursor++;
    switch (sel % 3) {
        case 0: marker = "AOC";  break;  /* Pentax v2/v3 / Casio v2 AOC branch */
        case 1: marker = "QVC";  break;  /* Casio v2 QVC branch */
        default: marker = NULL;  break;  /* Pentax v1 (no marker) */
    }

    /* Compose the MakerNote value bytes. */
    unsigned char mnote[2048];
    unsigned int mn = 0;
    if (marker) {
        mnote[mn++] = (unsigned char)marker[0];
        mnote[mn++] = (unsigned char)marker[1];
        mnote[mn++] = (unsigned char)marker[2];
        mnote[mn++] = 0;
        /* order marker bytes after the 4-byte magic */
        mnote[mn++] = motorola ? 'M' : 'I';
        mnote[mn++] = motorola ? 'M' : 'I';
    }
    /* Splice remaining fuzz bytes (count + entries) verbatim. */
    while (cursor < size && mn < sizeof(mnote)) {
        mnote[mn++] = data[cursor++];
    }
    /* Ensure at least a couple bytes exist for the tag-count short read. */
    while (mn < 8 && mn < sizeof(mnote)) {
        mnote[mn++] = 0x00;
    }

    unsigned int mnote_len = mn;

    /* Now assemble the full TIFF container. */
    unsigned int tiff_sz = 8 /* header */
                         + 2 + 12 + 4 /* IFD0 */
                         + mnote_len;
    unsigned int total = 6 + tiff_sz;

    unsigned char *out = (unsigned char *)malloc(total);
    if (!out) return NULL;
    unsigned int p = 0;

    memcpy(out + p, exif_hdr, 6); p += 6;

    unsigned int tiff_base = p; /* start of TIFF header */

    /* Byte order */
    out[p++] = motorola ? 'M' : 'I';
    out[p++] = motorola ? 'M' : 'I';
    /* 0x002a */
    if (motorola) { out[p++] = 0x00; out[p++] = 0x2a; }
    else          { out[p++] = 0x2a; out[p++] = 0x00; }
    /* IFD0 offset = 8 (relative to TIFF base) */
    if (motorola) { out[p++] = 0; out[p++] = 0; out[p++] = 0; out[p++] = 8; }
    else          { out[p++] = 8; out[p++] = 0; out[p++] = 0; out[p++] = 0; }

    /* IFD0: entry count = 1 */
    if (motorola) { out[p++] = 0; out[p++] = 1; }
    else          { out[p++] = 1; out[p++] = 0; }

    /* Entry: tag 0x927C (MakerNote), format UNDEFINED(7), count = mnote_len,
     * value offset -> start of mnote payload. */
    unsigned int mnote_off = tiff_base + 8 + 2 + 12 + 4; /* relative offset */
    unsigned int mnote_off_rel = mnote_off - tiff_base;
    unsigned int comp = mnote_len;

    if (motorola) {
        out[p++] = 0x92; out[p++] = 0x7C;               /* tag */
        out[p++] = 0x00; out[p++] = 0x07;               /* format UNDEFINED */
        out[p++] = (comp >> 24) & 0xff; out[p++] = (comp >> 16) & 0xff;
        out[p++] = (comp >> 8) & 0xff;  out[p++] = comp & 0xff; /* count */
        out[p++] = (mnote_off_rel >> 24) & 0xff; out[p++] = (mnote_off_rel >> 16) & 0xff;
        out[p++] = (mnote_off_rel >> 8) & 0xff;  out[p++] = mnote_off_rel & 0xff;
    } else {
        out[p++] = 0x7C; out[p++] = 0x92;               /* tag */
        out[p++] = 0x07; out[p++] = 0x00;               /* format UNDEFINED */
        out[p++] = comp & 0xff; out[p++] = (comp >> 8) & 0xff;
        out[p++] = (comp >> 16) & 0xff; out[p++] = (comp >> 24) & 0xff; /* count */
        out[p++] = mnote_off_rel & 0xff; out[p++] = (mnote_off_rel >> 8) & 0xff;
        out[p++] = (mnote_off_rel >> 16) & 0xff; out[p++] = (mnote_off_rel >> 24) & 0xff;
    }

    /* Next IFD offset = 0 */
    out[p++] = 0; out[p++] = 0; out[p++] = 0; out[p++] = 0;

    /* MakerNote payload */
    memcpy(out + p, mnote, mnote_len); p += mnote_len;

    *out_len = p;
    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    /*
     * Route 1 (NEW): drive the raw fuzz bytes through the streaming ExifLoader
     * API. The recorded PoC bytes flow unchanged into exif_loader_write and
     * then exif_data_load_data via exif_loader_get_data, keeping the PoC valid
     * while entering the region through a public entry point this set has not
     * used for the Pentax/MakerNote path.
     */
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            exif_loader_write(loader, (unsigned char *)data, (unsigned int)size);
            ExifData *ld = exif_loader_get_data(loader);
            if (ld) {
                /* Exercise mnote extraction paths (value-formatting siblings). */
                ExifMnoteData *mn = exif_data_get_mnote_data(ld);
                if (mn) {
                    int num = exif_mnote_data_count(mn);
                    for (int i = 0; i < num; ++i) {
                        char vbuf[256];
                        exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                    }
                }
                exif_data_unref(ld);
            }
            exif_loader_unref(loader);
        }
    }

    /*
     * Route 2 (variant container): synthesize a Pentax/Casio-identified
     * MakerNote so exif_mnote_data_pentax_load is reached with fuzzer-owned
     * marker/order/count/entry offsets, then feed it through the same loader
     * API so the Pentax-specific parsing executes.
     */
    {
        unsigned int blen = 0;
        unsigned char *blob = build_pentax_exif(data, size, &blen);
        if (blob) {
            ExifLoader *loader2 = exif_loader_new();
            if (loader2) {
                exif_loader_write(loader2, blob, blen);
                ExifData *pd = exif_loader_get_data(loader2);
                if (pd) {
                    ExifMnoteData *mn = exif_data_get_mnote_data(pd);
                    if (mn) {
                        int num = exif_mnote_data_count(mn);
                        for (int i = 0; i < num; ++i) {
                            char vbuf[256];
                            exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                            const char *nm = exif_mnote_data_get_name(mn, i);
                            (void)nm;
                        }
                    }
                    exif_data_unref(pd);
                }
                exif_loader_unref(loader2);
            }
            free(blob);
        }
    }

    return 0;
}