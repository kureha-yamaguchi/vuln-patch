#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Build an Exif blob whose IFD0 carries tag 0x927C (MakerNote) with an
   Apple-iOS MakerNote payload, splicing fuzz bytes into the fields that
   control the apple loader (tag count, per-entry bytes, offset). */
static size_t build_apple_exif(const uint8_t *data, size_t size,
                               unsigned char *out, size_t out_cap) {
    size_t p = 0;
    auto put = [&](const unsigned char *b, size_t n) {
        if (p + n > out_cap) n = (p < out_cap) ? out_cap - p : 0;
        memcpy(out + p, b, n);
        p += n;
    };
    auto put8 = [&](unsigned char v) { if (p < out_cap) out[p++] = v; };

    /* "Exif\0\0" header */
    const unsigned char hdr[6] = {'E','x','i','f',0,0};
    put(hdr, 6);

    /* TIFF header: II*\0 , IFD0 at offset 8 */
    const unsigned char tiff[8] = {'I','I', 0x2a,0x00, 0x08,0x00,0x00,0x00};
    put(tiff, 8);

    /* IFD0 : 1 entry */
    put8(0x01); put8(0x00);               /* entry count = 1 */

    /* Entry: tag=0x927C (MakerNote), format=UNDEFINED(7), count=N, valueoffset */
    put8(0x7C); put8(0x92);               /* tag 0x927C */
    put8(0x07); put8(0x00);               /* format UNDEFINED */

    /* MakerNote data length: let fuzzer own it (bytes 0..1), clamp to sane span.
       Payload size must be large enough to live, and offset points past IFD0. */
    unsigned int mnlen = 48;
    if (size >= 2) {
        mnlen = (unsigned int)data[0] | ((unsigned int)(data[1] & 0x01) << 8);
        if (mnlen < 22) mnlen = 22;
        if (mnlen > 300) mnlen = 300;
    }
    unsigned char lenb[4] = {
        (unsigned char)(mnlen & 0xff),
        (unsigned char)((mnlen >> 8) & 0xff),
        (unsigned char)((mnlen >> 16) & 0xff),
        (unsigned char)((mnlen >> 24) & 0xff)
    };
    put(lenb, 4);                         /* components/count */

    /* value offset: MakerNote data placed right after the IFD (offset 26
       in TIFF coords = after 2+12+4 IFD bytes starting at 8). IFD0 occupies
       8.. : 2(count)+12(entry)+4(next-ifd ptr) = 18 bytes => data at 26. */
    const unsigned int mn_tiff_off = 26;
    unsigned char offb[4] = {
        (unsigned char)(mn_tiff_off & 0xff),
        (unsigned char)((mn_tiff_off >> 8) & 0xff),
        0, 0
    };
    put(offb, 4);

    /* next IFD pointer = 0 */
    put8(0); put8(0); put8(0); put8(0);

    /* --- MakerNote payload at TIFF offset 26 (file offset 6+26=32) --- */
    /* Apple identification prefix: "Apple iOS\0\0\0" (12 bytes) */
    const unsigned char apple_id[12] = {
        'A','p','p','l','e',' ','i','O','S',0,0,0
    };
    put(apple_id, 12);

    /* Byte order marker at buf[ofs+12..13] where ofs=d->offset+6.
       Here d->offset == mn_tiff_off (offset_mnote). The apple loader uses
       buf = mnote data start; its internal indexing adds d->offset+6, so
       we provide the order marker + tcount + entries and let the fuzzer
       drive the offset-sensitive bytes. */
    unsigned char order0 = 'I', order1 = 'I';
    if (size >= 3 && (data[2] & 1)) { order0 = 'M'; order1 = 'M'; }
    put8(order0); put8(order1);

    /* tag count (2 bytes) — fuzzer owns it to violate the count assumption */
    unsigned char tc0 = 1, tc1 = 0;
    if (size >= 5) { tc0 = data[3]; tc1 = data[4]; }
    put8(tc0); put8(tc1);

    /* Fill the remaining MakerNote bytes with fuzzer-controlled entry bytes.
       We have emitted 12+2+2 = 16 bytes of MakerNote so far; pad / fill up
       to roughly mnlen with fuzz payload so per-entry format/components/
       offsets are attacker-controlled. */
    size_t payload_off = (size >= 5) ? 5 : size;
    unsigned int emitted = 16;
    while (emitted < mnlen + 64 && p < out_cap) {
        unsigned char v = 0;
        if (payload_off < size) v = data[payload_off++];
        else if (size) v = data[(emitted) % size];
        put8(v);
        emitted++;
    }

    return p;
}

static int mnote_count_oneshot(const unsigned char *blob, size_t n) {
    ExifData *ed = exif_data_new_from_data(blob, (unsigned int)n);
    if (!ed) return -1;
    int c = -1;
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (mn) c = exif_mnote_data_count(mn);
    exif_data_unref(ed);
    return c;
}

static int mnote_count_loader(const unsigned char *blob, size_t n,
                              unsigned int chunk) {
    ExifLoader *ld = exif_loader_new();
    if (!ld) return -2;
    if (chunk == 0) chunk = 1;
    size_t off = 0;
    while (off < n) {
        unsigned int step = chunk;
        if (off + step > n) step = (unsigned int)(n - off);
        /* exif_loader_write returns 1 to continue, 0 when done */
        int cont = exif_loader_write(ld, (unsigned char *)(blob + off), step);
        off += step;
        if (!cont) break;
    }
    ExifData *ed = exif_loader_get_data(ld);
    int c = -1;
    if (ed) {
        ExifMnoteData *mn = exif_data_get_mnote_data(ed);
        if (mn) c = exif_mnote_data_count(mn);
        exif_data_unref(ed);
    }
    exif_loader_unref(ld);
    return c;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Build the Apple MakerNote container, splicing fuzz-controlled fields. */
    static unsigned char blob[4096];
    size_t n = build_apple_exif(data, size, blob, sizeof(blob));
    if (n < 20) return 0;

    /* Route A (new): streaming loader path -> exif_loader_write ->
       exif_loader_get_data -> exif_data_load_data -> interpret_maker_note ->
       exif_mnote_data_apple_load. Drives the same bytes through a buffered
       entry point no accepted harness uses this way. */
    unsigned int chunk = 7;
    if (size >= 1) chunk = (unsigned int)data[size - 1];
    if (chunk == 0) chunk = 1;
    if (chunk > 64) chunk = 64;

    int c_loader = mnote_count_loader(blob, n, chunk);

    /* Route B (anchor): one-shot parse of the identical blob. */
    int c_oneshot = mnote_count_oneshot(blob, n);

    /* Metamorphic oracle: the two code paths parse byte-identical input,
       so a successfully-parsed MakerNote must yield the same entry count.
       A divergence (one path accepts, the other rejects, or different
       counts) on the SAME bytes signals a buffering-dependent parse bug —
       exactly the class of sibling defect a symptom-only fix would leave. */
    if (c_loader >= 0 && c_oneshot >= 0 && c_loader != c_oneshot) {
        fprintf(stderr,
                "[oracle:mnote-count-buffering] loader=%d oneshot=%d on "
                "identical %zu-byte blob\n", c_loader, c_oneshot, n);
        std::abort();
    }

    return 0;
}