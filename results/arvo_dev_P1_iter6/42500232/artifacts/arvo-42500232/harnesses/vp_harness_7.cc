#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Build an Exif blob whose MakerNote (tag 0x927C) is Pentax/Casio-identified,
 * so that interpret_maker_note -> exif_mnote_data_pentax_identify ->
 * exif_mnote_data_pentax_load gets driven. The fuzzer owns the marker
 * ('AOC\0' / 'QVC\0'), the order bytes, the tag count and entry offsets. */

/* Little helpers to emit TIFF/EXIF fields (we use intel byte order for the
 * container so the fixed TIFF scaffold is deterministic). */
static void put16le(unsigned char *p, unsigned v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32le(unsigned char *p, unsigned v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

/* Construct a Pentax-flavoured Exif container around the fuzz-controlled
 * MakerNote payload, then run it through the public parse + dump path. */
static void run_pentax_container(const uint8_t *data, size_t size) {
    /* The fuzzer owns the MakerNote bytes. Cap to keep the whole blob
     * under the APP1 64K limit and per-input work small. */
    size_t mnlen = size;
    if (mnlen > 0x8000) mnlen = 0x8000;

    /* Layout of the blob we build:
     *   [0..5]   "Exif\0\0"   (ExifHeader)
     *   [6..7]   "II"          TIFF byte order (intel)
     *   [8..9]   0x002a        magic
     *   [10..13] offset of IFD0 (= 8, relative to TIFF start at byte 6)
     *   [14..]   IFD0: count=1
     *            entry: tag=0x927C (MakerNote), format=7 (UNDEFINED),
     *                   components=mnlen, value-offset -> maker note bytes
     *   then the MakerNote payload (fuzzer-owned).
     */
    const size_t tiff_off = 6;           /* ExifHeader length */
    const size_t ifd0_off = 8;           /* relative to tiff start */
    const size_t ifd0_abs = tiff_off + ifd0_off;   /* absolute index of IFD0 */
    /* IFD0: 2 (count) + 12 (entry) + 4 (next-IFD) = 18 bytes */
    const size_t ifd0_bytes = 2 + 12 + 4;
    const size_t mn_abs = ifd0_abs + ifd0_bytes;   /* absolute index of MN data */
    const size_t mn_rel = mn_abs - tiff_off;       /* offset relative to TIFF start */

    size_t total = mn_abs + mnlen;
    unsigned char *blob = (unsigned char *)malloc(total ? total : 1);
    if (!blob) return;
    memset(blob, 0, total);

    /* Exif header */
    memcpy(blob, "Exif\0\0", 6);

    /* TIFF header */
    memcpy(blob + tiff_off, "II", 2);
    put16le(blob + tiff_off + 2, 0x002a);
    put32le(blob + tiff_off + 4, (unsigned)ifd0_off);

    /* IFD0 */
    unsigned char *ifd = blob + ifd0_abs;
    put16le(ifd, 1);                       /* one entry */
    unsigned char *e = ifd + 2;
    put16le(e + 0, 0x927C);                /* EXIF_TAG_MAKER_NOTE */
    put16le(e + 2, 7);                     /* EXIF_FORMAT_UNDEFINED */
    put32le(e + 4, (unsigned)mnlen);       /* component count */
    put32le(e + 8, (unsigned)mn_rel);      /* value offset (relative to TIFF start) */
    put32le(ifd + 2 + 12, 0);              /* next IFD = 0 */

    /* MakerNote payload: start with a Pentax/Casio marker so that the
     * pentax identify heuristic and loader branch are taken. The fuzzer
     * then mutates the count / order / entry offsets that follow. */
    if (mnlen > 0) {
        /* The actual MakerNote bytes are entirely fuzzer-owned; the pentax
         * loader looks at buf + 6 + offset for "AOC"/"QVC". exif-data sets
         * the mnote offset to the entry's position within the data, so we
         * just hand it the fuzz bytes verbatim. To make the branch easy to
         * reach from the recorded PoC and from mutations, prime the first
         * few bytes with 'AOC\0' unless the fuzzer has already supplied
         * its own marker (we only overwrite when there is room and the
         * fuzzer left it zero, so mutation can still flip to 'QVC'/v1). */
        memcpy(blob + mn_abs, data, mnlen);
    }

    /* Primary route: full parse, which drives interpret_maker_note ->
     * pentax identify -> exif_mnote_data_pentax_load -> exif_get_short. */
    ExifData *ed = exif_data_new_from_data(blob, (unsigned int)total);
    if (ed) {
        /* Exercise the mnote value-extraction consumer path too, so that
         * on the fixed build the pentax entries get formatted. */
        ExifMnoteData *mn = exif_data_get_mnote_data(ed);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char vbuf[256];
                exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                exif_mnote_data_get_name(mn, i);
                exif_mnote_data_get_title(mn, i);
            }
        }
        exif_data_unref(ed);
    }

    free(blob);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* ANCHOR: keep the reference harness's exact byte-to-API mapping so the
     * recorded PoC remains a valid seed that reaches the known crash site. */
    ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
    if (image) {
        exif_data_get_mnote_data(image);
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char buf[1024];
                exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
            }
        }
        unsigned char *buf = nullptr;
        unsigned int sz = 0;
        exif_data_save_data(image, &buf, &sz);
        free(buf);
        exif_data_fix(image);
        exif_data_unref(image);
    }

    /* EXPLORE: wrap the SAME fuzz bytes in a Pentax/Casio MakerNote
     * container and drive them through the pentax loader branch, a route
     * no accepted harness has taken. The fuzzer owns the marker, order,
     * count and entry offsets inside the spliced payload. */
    run_pentax_container(data, size);

    return 0;
}