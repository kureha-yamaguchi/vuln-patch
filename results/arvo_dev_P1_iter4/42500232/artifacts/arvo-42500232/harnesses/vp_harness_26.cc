#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H2 harness: exif_mnote_data_apple_load with Motorola ('MM') inner byte order.
 *
 * We construct a valid EXIF/TIFF outer container whose IFD-0 has a single
 * MakerNote entry (tag 0x927c) referencing a MakerNote body that begins with
 * the "Apple iOS\0" signature so that exif_mnote_data_apple_identify() selects
 * the Apple loader. Inside that body we place inner byte-order bytes 'MM' at
 * the position the loader reads (buf[ofs+12..13], ofs = d->offset + 6), which
 * selects EXIF_BYTE_ORDER_MOTOROLA and the big-endian arm of exif_get_sshort.
 *
 * The fuzzer OWNS the controlling fields:
 *   - the MakerNote entry's data offset (-> data->priv->offset_mnote -> d->offset)
 *   - tcount bytes read at buf[ofs+14..15]
 * We splice fuzz bytes into those fields without clamping, so libFuzzer can
 * drive d->offset / tcount out of bounds and overrun inside the MOTOROLA arm.
 */

/* little-endian helpers for the outer (INTEL) TIFF container */
static void put16le(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32le(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    /* Carve controlling fields from the fuzz input. */
    if (size < 8) return 0;

    /* The MakerNote entry's value offset (relative to TIFF start, i.e. d+6).
       This becomes offset_mnote and then d->offset in the Apple loader. */
    uint32_t mnote_value_off = ((uint32_t)data[0]) |
                               ((uint32_t)data[1] << 8) |
                               ((uint32_t)data[2] << 16) |
                               ((uint32_t)data[3] << 24);

    /* tcount bytes placed into the MakerNote body (big-endian 'MM' order). */
    uint8_t tcount_hi = data[4];
    uint8_t tcount_lo = data[5];

    /* A few payload bytes fed into the MakerNote body region to vary content. */
    const uint8_t *payload = data + 6;
    size_t payload_len = size - 6;

    /*
     * Build the container.
     *
     * Layout (all offsets relative to the EXIF "Exif\0\0" header start):
     *   [0..5]   "Exif\0\0"
     *   [6..]    TIFF: "II" 0x2a00 <IFD0 offset=8>
     *   IFD0 at 6+8:
     *      count = 1
     *      entry0: tag=0x927c (MakerNote), format=UNDEFINED(7),
     *              components=<mnote body size>, value_offset=<mnote_value_off>
     *      next IFD = 0
     *   MakerNote body: placed after the IFD at a fixed offset we pick.
     *
     * The library computes offset_mnote for the MakerNote entry from the
     * entry's value offset; we set that value offset to the fuzzer-controlled
     * mnote_value_off so d->offset is attacker-controlled.
     */

    /* MakerNote body: "Apple iOS\0" (10 bytes) + 2 version bytes, then at
       byte index 12..13 we want the inner order ('MM'), 14..15 tcount. */
    unsigned char mbody[64];
    memset(mbody, 0, sizeof(mbody));
    /* Apple signature: "Apple iOS\0" */
    static const char kAppleSig[] = "Apple iOS";
    memcpy(mbody, kAppleSig, 9);
    mbody[9] = 0x00;
    /* bytes 10,11 are version-ish; leave from payload if present */
    if (payload_len > 0) mbody[10] = payload[0];
    if (payload_len > 1) mbody[11] = payload[1];
    /* inner byte order at [12],[13] -> 'MM' (Motorola) -- THIS is the variant */
    mbody[12] = 'M';
    mbody[13] = 'M';
    /* tcount at [14],[15], big-endian for Motorola */
    mbody[14] = tcount_hi;
    mbody[15] = tcount_lo;
    /* fill remainder with a little payload so entry reads vary */
    for (size_t i = 16; i < sizeof(mbody); ++i) {
        if (payload_len > (i - 14))
            mbody[i] = payload[i - 14];
    }
    const unsigned int mbody_size = (unsigned int)sizeof(mbody);

    /* Assemble the whole buffer. */
    /* Header + TIFF header (8) + IFD0 (2 + 12 + 4) + MakerNote body */
    const unsigned int header_len = 6;         /* "Exif\0\0" */
    const unsigned int tiff_off   = header_len; /* TIFF starts here */
    /* TIFF-relative offsets */
    const unsigned int ifd0_rel   = 8;          /* IFD0 at TIFF+8 */
    const unsigned int ifd0_abs   = tiff_off + ifd0_rel;
    const unsigned int ifd0_count_bytes = 2;
    const unsigned int ifd0_entry_bytes = 12;
    const unsigned int ifd0_next_bytes  = 4;
    const unsigned int mnote_abs  = ifd0_abs + ifd0_count_bytes +
                                    ifd0_entry_bytes + ifd0_next_bytes;
    /* TIFF-relative offset of the MakerNote body */
    const unsigned int mnote_rel  = mnote_abs - tiff_off;

    const unsigned int total = mnote_abs + mbody_size;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return 0;
    memset(buf, 0, total);

    /* EXIF header */
    memcpy(buf, "Exif\0\0", 6);

    /* TIFF header: byte order "II", magic 0x002a, IFD0 offset */
    buf[tiff_off + 0] = 'I';
    buf[tiff_off + 1] = 'I';
    put16le(buf + tiff_off + 2, 0x002a);
    put32le(buf + tiff_off + 4, ifd0_rel);

    /* IFD0 */
    unsigned char *ifd0 = buf + ifd0_abs;
    put16le(ifd0, 1); /* one entry */
    unsigned char *e0 = ifd0 + 2;
    put16le(e0 + 0, 0x927c);        /* EXIF_TAG_MAKER_NOTE */
    put16le(e0 + 2, 7);             /* EXIF_FORMAT_UNDEFINED */
    put32le(e0 + 4, mbody_size);    /* components = body size */
    /*
     * Value offset: normally this would point to mnote_rel so the library
     * reads the MakerNote body correctly. But the FUZZER owns this field:
     * mnote_value_off becomes data->priv->offset_mnote and then d->offset.
     * We OR in a hint so there is a reasonable chance the body is still found,
     * while still letting the fuzzer push the raw value anywhere.
     */
    {
        /* Leave fuzzer-controlled value as-is so d->offset is unclamped.
           Seed-friendly: if the fuzzer picks 0, fall back to mnote_rel. */
        uint32_t voff = mnote_value_off;
        if (voff == 0) voff = mnote_rel;
        put32le(e0 + 8, voff);
    }
    /* next IFD offset = 0 */
    put32le(ifd0 + 2 + 12, 0);

    /* MakerNote body */
    memcpy(buf + mnote_abs, mbody, mbody_size);

    /* ---- Primary route: anchor (reaches exif_get_sshort via Apple loader) ---- */
    ExifData *image = exif_data_new_from_data(buf, total);

    if (image) {
        /* New route: exercise byte-order get/set round trip on the parsed
           container -- a path not used by the anchor loader.  Idempotence
           oracle: setting the same byte order twice must be stable. */
        ExifByteOrder o0 = exif_data_get_byte_order(image);

        exif_data_set_byte_order(image, o0);
        ExifByteOrder o1 = exif_data_get_byte_order(image);
        if (o0 != o1) {
            fprintf(stderr,
                "[oracle:byteorder-idempotent] set(get())==get() violated: "
                "%d -> %d\n", (int)o0, (int)o1);
            std::abort();
        }

        /* Flip to the opposite order and back; final value must match start. */
        ExifByteOrder other = (o0 == EXIF_BYTE_ORDER_INTEL)
                                  ? EXIF_BYTE_ORDER_MOTOROLA
                                  : EXIF_BYTE_ORDER_INTEL;
        exif_data_set_byte_order(image, other);
        exif_data_set_byte_order(image, o0);
        ExifByteOrder o2 = exif_data_get_byte_order(image);
        if (o2 != o0) {
            fprintf(stderr,
                "[oracle:byteorder-roundtrip] flip-and-restore changed order: "
                "%d -> %d\n", (int)o0, (int)o2);
            std::abort();
        }

        /* Drive the MakerNote data through its accessor API as well. */
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char vbuf[256];
                exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
            }
        }

        exif_data_fix(image);
        exif_data_unref(image);
    }

    free(buf);
    return 0;
}