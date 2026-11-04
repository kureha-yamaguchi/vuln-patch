#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Drive the parsed data deeper, like the reference harness, but keep it small. */
static void exercise(ExifData *image) {
    if (!image) return;
    exif_data_get_mnote_data(image);
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char vbuf[256];
            exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
        }
    }
    exif_data_unref(image);
}

/*
 * Build an Apple-identified MakerNote container whose single tag entry has a
 * fuzzer-controlled format/components (driving dsize>4) and a fuzzer-controlled
 * 32-bit data offset, so that dofs = d->offset + exif_get_long(buf+ofs+8) runs
 * past the end of buf during the memcpy in exif_mnote_data_apple_load.
 *
 * The bytes that select Apple dialect and byte order are fixed; the bytes that
 * matter (format / components / data offset) are spliced from the fuzz input.
 */
static unsigned char *build_apple_container(const uint8_t *data, size_t size,
                                            unsigned int *out_len) {
    /* Need a few controlling bytes from the fuzzer. */
    if (size < 12) return nullptr;

    /* Carve the controlling fields explicitly, giving libFuzzer the full range. */
    uint16_t ent_tag    = (uint16_t)(data[0] | (data[1] << 8));
    uint16_t ent_format = (uint16_t)(data[2] | (data[3] << 8));
    uint32_t ent_comps  = (uint32_t)(data[4] | (data[5] << 8) |
                                     (data[6] << 16) | (data[7] << 24));
    uint32_t ent_dofs   = (uint32_t)(data[8] | (data[9] << 8) |
                                     (data[10] << 16) | (data[11] << 24));

    /*
     * Layout (Intel byte order throughout):
     *   "Exif\0\0"                         (6)   EXIF header
     *   TIFF header: "II" 2a 00, IFD0 ofs  (8)   -> IFD0 at offset 8
     *   IFD0: n=1 entry
     *     entry: tag=0x927c (MakerNote), format=UNDEFINED(7),
     *            count=mnote_len, value-offset -> MakerNote body
     *   next-IFD = 0
     *   MakerNote body: "Apple iOS\0\0\0" + "MM"/"II" probe + tcount=1
     *                   + one tag entry (12 bytes) + trailer
     */

    /* MakerNote body. offset_mnote (d->offset) is the file offset of this body
       relative to the TIFF start (i.e. after the "Exif\0\0" 6-byte header). */

    /* Apple signature "Apple iOS\0\0\0\0" is 14 bytes in known layouts;
       the loader reads buf[ofs+12..] where ofs = d->offset + 6. */
    unsigned char mnote[64];
    unsigned int m = 0;
    const char *sig = "Apple iOS";          /* 9 chars */
    memcpy(mnote + m, sig, 9); m += 9;
    mnote[m++] = 0x00;                        /* pad */
    mnote[m++] = 0x00;
    mnote[m++] = 0x00;                        /* now at ofs+12 relative... */
    /* byte-order marker at (relative) +12,+13 : choose INTEL */
    mnote[m++] = 'I';
    mnote[m++] = 'I';
    /* tcount at +14,+15 = 1 */
    mnote[m++] = 0x01;
    mnote[m++] = 0x00;
    /* one tag entry: tag(2) format(2) components(4) data-offset(4) */
    mnote[m++] = (unsigned char)(ent_tag & 0xff);
    mnote[m++] = (unsigned char)((ent_tag >> 8) & 0xff);
    mnote[m++] = (unsigned char)(ent_format & 0xff);
    mnote[m++] = (unsigned char)((ent_format >> 8) & 0xff);
    mnote[m++] = (unsigned char)(ent_comps & 0xff);
    mnote[m++] = (unsigned char)((ent_comps >> 8) & 0xff);
    mnote[m++] = (unsigned char)((ent_comps >> 16) & 0xff);
    mnote[m++] = (unsigned char)((ent_comps >> 24) & 0xff);
    mnote[m++] = (unsigned char)(ent_dofs & 0xff);
    mnote[m++] = (unsigned char)((ent_dofs >> 8) & 0xff);
    mnote[m++] = (unsigned char)((ent_dofs >> 16) & 0xff);
    mnote[m++] = (unsigned char)((ent_dofs >> 24) & 0xff);
    unsigned int mnote_len = m;

    /* Assemble TIFF part (after "Exif\0\0"). */
    unsigned char tiff[128];
    unsigned int t = 0;
    tiff[t++] = 'I'; tiff[t++] = 'I';        /* byte order */
    tiff[t++] = 0x2a; tiff[t++] = 0x00;      /* 0x002a */
    /* IFD0 offset = 8 */
    tiff[t++] = 0x08; tiff[t++] = 0x00; tiff[t++] = 0x00; tiff[t++] = 0x00;

    /* IFD0 at offset 8: n = 1 */
    tiff[t++] = 0x01; tiff[t++] = 0x00;
    /* entry: MakerNote tag 0x927c */
    tiff[t++] = 0x7c; tiff[t++] = 0x92;
    /* format = UNDEFINED (7) */
    tiff[t++] = 0x07; tiff[t++] = 0x00;
    /* count = mnote_len */
    tiff[t++] = (unsigned char)(mnote_len & 0xff);
    tiff[t++] = (unsigned char)((mnote_len >> 8) & 0xff);
    tiff[t++] = 0x00; tiff[t++] = 0x00;

    /* Value offset: MakerNote body goes right after next-IFD (4 bytes).
       Current t after we also write next-IFD(4): mnote starts at t+4.
       We'll compute after reserving next-IFD. */
    unsigned int value_off_pos = t;
    tiff[t++] = 0x00; tiff[t++] = 0x00; tiff[t++] = 0x00; tiff[t++] = 0x00;

    /* next IFD offset = 0 */
    tiff[t++] = 0x00; tiff[t++] = 0x00; tiff[t++] = 0x00; tiff[t++] = 0x00;

    /* MakerNote body offset within TIFF (this is offset_mnote / d->offset). */
    unsigned int mnote_off = t;
    /* patch value offset */
    tiff[value_off_pos + 0] = (unsigned char)(mnote_off & 0xff);
    tiff[value_off_pos + 1] = (unsigned char)((mnote_off >> 8) & 0xff);
    tiff[value_off_pos + 2] = (unsigned char)((mnote_off >> 16) & 0xff);
    tiff[value_off_pos + 3] = (unsigned char)((mnote_off >> 24) & 0xff);

    if (t + mnote_len > sizeof(tiff)) return nullptr;
    memcpy(tiff + t, mnote, mnote_len);
    t += mnote_len;

    /* Final buffer: "Exif\0\0" + tiff. */
    unsigned int total = 6 + t;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return nullptr;
    memcpy(buf, "Exif\0\0", 6);
    memcpy(buf + 6, tiff, t);
    *out_len = total;
    return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* 1) ANCHOR: feed the PoC bytes to the real API exactly like the reference
       harness, so the recorded PoC still reaches exif_mnote_data_apple_load. */
    ExifData *image = exif_data_new_from_data(data, size);
    exercise(image);

    /* 2) EXPLORE (H1): build an Apple MakerNote container whose entry's data
       offset / format / components come from the fuzzer, and drive it through a
       DIFFERENT public entry point: the streaming ExifLoader. This reaches
       exif_mnote_data_apple_load via exif_loader_get_data -> exif_data_load_data,
       exercising the per-entry memcpy(buf+dofs, dsize) overflow path. */
    unsigned int clen = 0;
    unsigned char *container = build_apple_container(data, size, &clen);
    if (container) {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            exif_loader_write(loader, container, clen);
            ExifData *ld = exif_loader_get_data(loader);
            exercise(ld);
            exif_loader_unref(loader);
        }
        free(container);
    }

    return 0;
}