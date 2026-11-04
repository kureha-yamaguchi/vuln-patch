#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H5: drive exif_mnote_data_pentax_load via a Pentax/Casio-identified
 * MakerNote. We build an Exif/TIFF container in-harness whose IFD0 carries
 * tag 0x927C (MakerNote) with an 'AOC\0' or 'QVC\0' marker, then let the
 * fuzzer own the marker-order bytes, the tag count, and the entry offsets.
 *
 * New route into the region:
 *   - we drive the SAME constructed blob through exif_loader_* (loader path
 *     into exif_loader_get_data -> exif_data_load_data -> interpret_maker_note
 *     -> exif_mnote_data_pentax_load) splitting the input into two chunks,
 *     which the reference harness never does for a self-built Pentax blob.
 *   - metamorphic oracle: parsing the same bytes twice (loader path and
 *     direct path) must agree on the MakerNote tag count. Any correct parser
 *     is deterministic on identical input regardless of entry point.
 */

/* append helpers */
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

/* count MakerNote tags, returning -1 if no mnote data */
static int count_mnote(ExifData *ed) {
    if (!ed) return -1;
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (!mn) return -1;
    return exif_mnote_data_count(mn);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need a few control bytes plus some payload. */
    if (size < 8) return 0;

    /*
     * Carve controlling fields straight from the fuzz bytes, unclamped:
     *   data[0] bit0 -> choose 'AOC' vs 'QVC' marker variant
     *   data[1],data[2] -> the marker's order bytes (buf[datao+4..5]),
     *                      which select pentaxV3 INTEL/MOTOROLA/pentaxV2.
     *   data[3],data[4] -> the Pentax tag-count short (exif_get_short at datao)
     * The remaining bytes become the raw MakerNote body, giving the fuzzer
     * direct control over per-entry offsets/sizes the loader will trust.
     */
    const unsigned char ctl0 = data[0];
    const unsigned char order_hi = data[1];
    const unsigned char order_lo = data[2];
    const unsigned char cnt_lo = data[3];
    const unsigned char cnt_hi = data[4];

    const uint8_t *body = data + 5;
    size_t body_len = size - 5;
    /* Keep per-input work bounded. */
    if (body_len > 4096) body_len = 4096;

    /*
     * Build the MakerNote value block. Layout the Pentax loader expects at
     * datao = 6 + n->offset; n->offset comes from the IFD MakerNote offset
     * relative to TIFF start. We place the MakerNote value right after the
     * header block so n->offset lands exactly where our marker sits.
     *
     * MakerNote value = marker(4) + order(2) + count(2) + body...
     */
    unsigned char marker[4];
    if (ctl0 & 1) {
        marker[0] = 'A'; marker[1] = 'O'; marker[2] = 'C'; marker[3] = 0;
    } else {
        marker[0] = 'Q'; marker[1] = 'V'; marker[2] = 'C'; marker[3] = 0;
    }

    /* mnote value size: marker(4) + order(2) + count(2) + body */
    size_t mnote_val = 4 + 2 + 2 + body_len;
    if (mnote_val < 8) mnote_val = 8;

    /*
     * TIFF structure (Intel byte order):
     *   [0..1]   "II"
     *   [2..3]   0x002a
     *   [4..7]   offset to IFD0 (= 8)
     *   [8..9]   entry count = 1
     *   [10..21] entry: tag=0x927C, fmt=UNDEFINED(7), count=mnote_val,
     *            value-offset -> points to MakerNote value block
     *   [22..25] next IFD offset = 0
     *   [26..]   MakerNote value block
     *
     * Then prepend the 6-byte "Exif\0\0" header so exif_data_load_data finds
     * it at the start.
     */
    const unsigned int tiff_hdr = 8;         /* II,2a,offset */
    const unsigned int ifd_count_off = 8;    /* entry count */
    const unsigned int ifd_entry_off = 10;   /* 12-byte entry */
    const unsigned int next_ifd_off = 22;    /* 4 bytes */
    const unsigned int mnote_off = 26;       /* MakerNote value block */

    size_t tiff_len = mnote_off + mnote_val;
    size_t total = 6 /*Exif hdr*/ + tiff_len;

    unsigned char *blob = (unsigned char *)malloc(total);
    if (!blob) return 0;
    memset(blob, 0, total);

    /* Exif header */
    memcpy(blob, "Exif\0\0", 6);
    unsigned char *tiff = blob + 6;

    /* TIFF header, Intel */
    tiff[0] = 'I'; tiff[1] = 'I';
    put16le(tiff + 2, 0x002a);
    put32le(tiff + 4, tiff_hdr);

    /* IFD0 */
    put16le(tiff + ifd_count_off, 1);

    /* entry: tag 0x927C (MAKER_NOTE), format 7 (UNDEFINED), count = mnote_val */
    unsigned char *ent = tiff + ifd_entry_off;
    put16le(ent + 0, 0x927C);
    put16le(ent + 2, 7);                 /* EXIF_FORMAT_UNDEFINED */
    put32le(ent + 4, (unsigned int)mnote_val);
    put32le(ent + 8, mnote_off);         /* value offset within TIFF */

    /* next IFD = 0 */
    put32le(tiff + next_ifd_off, 0);

    /* MakerNote value block: marker + order + count + body */
    unsigned char *mv = tiff + mnote_off;
    memcpy(mv, marker, 4);
    mv[4] = order_hi;   /* buf[datao+4] */
    mv[5] = order_lo;   /* buf[datao+5] */
    mv[6] = cnt_lo;     /* exif_get_short low (Intel) */
    mv[7] = cnt_hi;     /* exif_get_short high */
    if (body_len > 0)
        memcpy(mv + 8, body, body_len);

    /*
     * Route 1 (NEW): feed the self-built Pentax blob through the loader API
     * in two chunks. This drives exif_loader_write -> exif_loader_get_data
     * -> exif_data_load_data -> interpret_maker_note -> pentax_load, a path
     * no accepted harness exercises for a harness-constructed Pentax blob.
     */
    int loader_count = -1;
    {
        ExifLoader *ldr = exif_loader_new();
        if (ldr) {
            size_t half = total / 2;
            if (half == 0) half = total;
            exif_loader_write(ldr, blob, (unsigned int)half);
            if (half < total)
                exif_loader_write(ldr, blob + half, (unsigned int)(total - half));
            ExifData *led = exif_loader_get_data(ldr);
            if (led) {
                loader_count = count_mnote(led);
                /* exercise value formatting on the Pentax entries */
                ExifMnoteData *mn = exif_data_get_mnote_data(led);
                if (mn) {
                    int num = exif_mnote_data_count(mn);
                    if (num > 1000) num = 1000;
                    for (int i = 0; i < num; ++i) {
                        char vb[256];
                        exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
                    }
                }
                exif_data_unref(led);
            }
            exif_loader_unref(ldr);
        }
    }

    /*
     * Route 2: parse the same bytes directly. Anchor on the original
     * byte-to-API mapping (exif_data_new_from_data(data,size)) as well so a
     * mutated PoC still reaches the Apple path, then also parse our blob.
     */
    int direct_count = -1;
    {
        ExifData *ded = exif_data_new_from_data(blob, (unsigned int)total);
        if (ded) {
            direct_count = count_mnote(ded);
            exif_data_unref(ded);
        }
    }

    /*
     * Metamorphic oracle: two independent parses of identical bytes (loader
     * path vs direct path) must agree on the MakerNote tag count. Any correct
     * implementation is deterministic on identical input regardless of entry
     * point; divergence means a parse decision depends on hidden state, which
     * is exactly the kind of defect a symptom-only fix can leave behind.
     */
    if (loader_count >= 0 && direct_count >= 0 &&
        loader_count != direct_count) {
        fprintf(stderr,
                "[oracle:pentax-parse-determinism] loader=%d direct=%d for "
                "identical bytes\n",
                loader_count, direct_count);
        std::abort();
    }

    free(blob);

    /*
     * Anchor: also drive the raw fuzz bytes through the exact reference
     * mapping so the seeded PoC still reaches its site and mutations of it
     * keep the Apple/Pentax identification machinery live.
     */
    ExifData *raw = exif_data_new_from_data(data, (unsigned int)size);
    if (raw) {
        ExifMnoteData *mn = exif_data_get_mnote_data(raw);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            if (num > 1000) num = 1000;
            for (int i = 0; i < num; ++i) {
                char vb[256];
                exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
            }
        }
        exif_data_unref(raw);
    }

    return 0;
}