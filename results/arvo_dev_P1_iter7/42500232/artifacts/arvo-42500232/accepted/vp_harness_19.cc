#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-mnote-data.h>

// Append a 16-bit value in little-endian
static void put16(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

/*
 * Build a complete EXIF blob (starting with "Exif\0\0") whose IFD0 carries a
 * MakerNote tag (0x927c) containing a Fuji MakerNote body:
 *     "FUJIFILM" + 4-byte IFD offset (within the MakerNote) + a nested IFD.
 * The Fuji identify() heuristic keys on the "FUJIFILM" magic.  The fuzzer owns
 * the nested entry count, per-entry tag/format/components/offset words, so the
 * resulting entry->data buffers (allocated during fuji load) can be made short
 * or malformed, driving mnote_fuji_entry_get_value -> exif_get_sshort over-reads.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /* Primary anchor: feed the raw bytes to the public API exactly like the
     * reference harness, so the recorded PoC remains a valid seed and the
     * original Apple-MakerNote path is still reachable by mutations. */
    {
        ExifData *image = exif_data_new_from_data(data, size);
        if (image) {
            exif_data_get_mnote_data(image);
            /* Drive the value-interpretation path for whatever MakerNote the
             * parser selected (Apple / Canon / Fuji / ...). */
            ExifMnoteData *mn = exif_data_get_mnote_data(image);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num; ++i) {
                    char buf[1024];
                    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
                }
            }
            exif_data_fix(image);
            exif_data_unref(image);
        }
    }

    /* ---- Secondary route: synthesize a Fuji MakerNote so the Fuji loader and
     *      mnote_fuji_entry_get_value (a sibling exif_get_sshort caller that no
     *      accepted harness reaches) run on fuzzer-controlled entry words. ---- */

    if (size < 16)
        return 0;

    /* Carve controlling fields from the fuzz bytes. */
    const uint8_t *p = data;
    size_t rem = size;

    unsigned int ncount = p[0] & 0x1f;           /* nested IFD entry count (small-ish) */
    unsigned int fuji_ifd_off = 12;              /* offset to nested IFD within MakerNote */
    p += 1; rem -= 1;

    /* Fuji MakerNote body:
     *   [0..7]   "FUJIFILM"
     *   [8..11]  little-endian offset to nested IFD (relative to MakerNote start)
     *   [off]    2-byte entry count
     *   then ncount entries of 12 bytes each:
     *       tag(2) format(2) components(4) value/offset(4)
     *   Fuji MakerNote is always little-endian.
     */
    unsigned int entries_bytes = ncount * 12;
    unsigned int mnote_len = fuji_ifd_off + 2 + entries_bytes + 64; /* + slack for inline data */
    if (mnote_len < 32) mnote_len = 32;
    if (mnote_len > 4096) mnote_len = 4096;

    unsigned char *mnote = (unsigned char *)malloc(mnote_len);
    if (!mnote) return 0;
    memset(mnote, 0, mnote_len);

    memcpy(mnote, "FUJIFILM", 8);
    put32(mnote + 8, fuji_ifd_off);
    put16(mnote + fuji_ifd_off, ncount);

    /* Fill each entry with fuzzer bytes (tag/format/components/valueoffset).
     * We deliberately DO NOT clamp format/components so dsize and offset can be
     * pathological, exercising the trust-the-count / trust-the-offset path. */
    for (unsigned int i = 0; i < ncount; ++i) {
        unsigned char *e = mnote + fuji_ifd_off + 2 + i * 12;
        unsigned int t = 0, f = 0, c = 0, vo = 0;
        if (rem >= 2) { t = p[0] | (p[1] << 8); p += 2; rem -= 2; }
        if (rem >= 2) { f = p[0] | (p[1] << 8); p += 2; rem -= 2; }
        if (rem >= 4) { c = p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24); p += 4; rem -= 4; }
        if (rem >= 4) { vo = p[0] | (p[1] << 8) | (p[2] << 16) | (p[3] << 24); p += 4; rem -= 4; }
        put16(e + 0, t);
        put16(e + 2, f);
        put32(e + 4, c);
        put32(e + 8, vo);
    }

    /* Now wrap this MakerNote body inside a minimal EXIF/TIFF container with an
     * IFD0 holding a single MakerNote tag (0x927c, UNDEFINED format). */

    /* TIFF layout (after "Exif\0\0"):
     *   tiff[0..1]   "II"
     *   tiff[2..3]   0x002a
     *   tiff[4..7]   IFD0 offset = 8
     *   tiff[8..9]   entry count = 1
     *   tiff[10..21] MakerNote entry (12 bytes)
     *   tiff[22..25] next IFD offset = 0
     *   tiff[26...]  MakerNote data
     */
    const unsigned int header = 6;                 /* "Exif\0\0" */
    const unsigned int tiff_base = header;         /* TIFF starts here */
    const unsigned int ifd0_off = 8;               /* relative to tiff_base */
    const unsigned int ifd0_count_off = tiff_base + ifd0_off;      /* 2 bytes */
    const unsigned int ifd0_entry_off = ifd0_count_off + 2;        /* 12 bytes */
    const unsigned int ifd0_next_off = ifd0_entry_off + 12;        /* 4 bytes */
    const unsigned int mnote_data_off = ifd0_next_off + 4;         /* MakerNote payload */

    unsigned int total = mnote_data_off + mnote_len;
    unsigned char *blob = (unsigned char *)malloc(total);
    if (!blob) { free(mnote); return 0; }
    memset(blob, 0, total);

    memcpy(blob, "Exif\0\0", 6);
    memcpy(blob + tiff_base, "II", 2);
    put16(blob + tiff_base + 2, 0x002a);
    put32(blob + tiff_base + 4, ifd0_off);

    put16(blob + ifd0_count_off, 1);              /* one entry */

    /* MakerNote entry: tag 0x927c, format 7 (UNDEFINED), components = mnote_len,
     * value offset = mnote_data_off - tiff_base (TIFF-relative). */
    unsigned char *me = blob + ifd0_entry_off;
    put16(me + 0, 0x927c);                         /* EXIF_TAG_MAKER_NOTE */
    put16(me + 2, 7);                              /* UNDEFINED */
    put32(me + 4, mnote_len);                      /* components (byte count) */
    put32(me + 8, mnote_data_off - tiff_base);     /* offset to payload */

    put32(blob + ifd0_next_off, 0);               /* no next IFD */

    memcpy(blob + mnote_data_off, mnote, mnote_len);

    /* Route A: parse via the normal in-memory API, then force value
     * interpretation (reaches mnote_fuji_entry_get_value -> exif_get_sshort). */
    {
        ExifData *fd = exif_data_new_from_data(blob, total);
        if (fd) {
            ExifMnoteData *mn = exif_data_get_mnote_data(fd);
            if (mn) {
                int n = exif_mnote_data_count(mn);
                for (int i = 0; i < n; ++i) {
                    char vbuf[1024];
                    exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                    exif_mnote_data_get_name(mn, i);
                    exif_mnote_data_get_title(mn, i);
                    exif_mnote_data_get_description(mn, i);
                }
            }
            exif_data_unref(fd);
        }
    }

    /* Route B: deliver the SAME bytes through the streaming loader entry point
     * (exif_loader_write + exif_loader_get_data) — a different public path into
     * exif_data_load_data -> interpret_maker_note -> fuji load.  This is a route
     * the accepted Apple/Canon harnesses do not drive for the Fuji dialect. */
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            exif_loader_write(loader, blob, total);
            ExifData *ld = exif_loader_get_data(loader);
            if (ld) {
                ExifMnoteData *mn = exif_data_get_mnote_data(ld);
                if (mn) {
                    int n = exif_mnote_data_count(mn);
                    for (int i = 0; i < n; ++i) {
                        char vbuf[1024];
                        exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                    }
                }
                exif_data_unref(ld);
            }
            exif_loader_unref(loader);
        }
    }

    free(blob);
    free(mnote);
    return 0;
}