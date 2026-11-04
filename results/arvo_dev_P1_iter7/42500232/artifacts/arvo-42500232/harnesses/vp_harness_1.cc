#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// H2: Drive exif_mnote_data_canon_load via the public exif_data_new_from_data
// entry point. We build an EXIF/TIFF container whose IFD0 carries a MakerNote
// tag plus a "Make" tag of "Canon", so that exif_mnote_data_canon_identify
// selects the Canon loader. The fuzzer owns the MakerNote body: the tag-count
// word and per-entry format/components fields that drive the trust-the-count /
// trust-the-offset reads inside exif_mnote_data_canon_load.
//
// We do NOT clamp the attacker-controlled count/format/components so the
// fuzzer can drive the same over-read assumption violated by the original
// Apple crash, but through the Canon dialect.

static void mnote_dump(ExifData *data) {
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char buf[1024];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        }
    }
}

static void dump_value(ExifEntry *entry, void *user_data) {
    char buf[1024];
    exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
    exif_content_foreach_entry(content, dump_value, NULL);
}

static void data_dump(ExifData *data) {
    exif_data_foreach_content(data, data_func, NULL);
}

// Little-endian helpers for building the TIFF container.
static void put16(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // We need at least a few bytes to carve the MakerNote fields from.
    if (size < 8)
        return 0;

    // The payload is the fuzzed MakerNote body (what exif_mnote_data_canon_load
    // receives as buf/buf_size). Give the fuzzer the whole remaining range.
    // Cap it so the per-input container stays small/fast.
    size_t mnote_len = size;
    if (mnote_len > 0x8000)
        mnote_len = 0x8000;

    // ----- Build the EXIF container in memory -----
    //
    // Layout:
    //   "Exif\0\0"                         (6 bytes, ExifHeader)
    //   TIFF header: "II" 0x002a offset=8  (8 bytes)
    //   IFD0:
    //     count = 2 entries
    //       entry[0] = Make  (0x010f), ASCII, "Canon\0" (6 bytes, inline ptr)
    //       entry[1] = MakerNote (0x927c), UNDEFINED, components=mnote_len,
    //                  value offset -> start of maker note body
    //     next IFD offset = 0
    //   "Canon\0" string data
    //   MakerNote body (fuzzed)
    //
    // All offsets are relative to the start of the TIFF header (i.e. after the
    // 6-byte ExifHeader).

    const size_t exif_hdr_len = 6;
    const size_t tiff_hdr_len = 8;        // II 2a 00 + ifd0 offset (4)
    const size_t ifd0_off = 8;            // IFD0 directly after TIFF header
    const uint16_t num_entries = 2;
    const size_t ifd0_len = 2 + (size_t)num_entries * 12 + 4; // count+entries+next

    const char make_str[] = "Canon";       // NUL-terminated
    const size_t make_data_len = sizeof(make_str); // includes NUL => 6

    // Positions (relative to TIFF start):
    const size_t make_data_off = ifd0_off + ifd0_len;
    const size_t mnote_body_off = make_data_off + make_data_len;

    const size_t tiff_total = tiff_hdr_len + ifd0_len + make_data_len + mnote_len;
    const size_t total = exif_hdr_len + tiff_total;

    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf)
        return 0;
    memset(buf, 0, total);

    // ExifHeader
    memcpy(buf, "Exif\0\0", 6);

    // TIFF header (Intel byte order)
    unsigned char *tiff = buf + exif_hdr_len;
    tiff[0] = 'I';
    tiff[1] = 'I';
    put16(tiff + 2, 0x002a);
    put32(tiff + 4, (uint32_t)ifd0_off);

    // IFD0
    unsigned char *ifd0 = tiff + ifd0_off;
    put16(ifd0, num_entries);

    // entry[0]: Make (0x010f), ASCII (format 2), count = make_data_len,
    //           value offset -> make_data_off
    unsigned char *e0 = ifd0 + 2;
    put16(e0 + 0, 0x010f);                   // tag
    put16(e0 + 2, 2);                        // format ASCII
    put32(e0 + 4, (uint32_t)make_data_len);  // components
    put32(e0 + 8, (uint32_t)make_data_off);  // value offset

    // entry[1]: MakerNote (0x927c), UNDEFINED (format 7), count = mnote_len,
    //           value offset -> mnote_body_off
    unsigned char *e1 = ifd0 + 2 + 12;
    put16(e1 + 0, 0x927c);                    // tag EXIF_TAG_MAKER_NOTE
    put16(e1 + 2, 7);                         // format UNDEFINED
    put32(e1 + 4, (uint32_t)mnote_len);       // components
    put32(e1 + 8, (uint32_t)mnote_body_off);  // value offset

    // next IFD offset = 0
    put32(ifd0 + 2 + 24, 0);

    // Make string data
    memcpy(tiff + make_data_off, make_str, make_data_len);

    // MakerNote body: the fuzzed bytes. This is where the Canon loader reads
    // the tag count (exif_get_short at buf+datao) and per-entry
    // format/components fields. The fuzzer fully controls them.
    memcpy(tiff + mnote_body_off, data, mnote_len);

    // ----- Parse via the real public API -----
    ExifData *image = exif_data_new_from_data(buf, (unsigned int)total);
    if (image) {
        exif_data_get_mnote_data(image);
        data_dump(image);
        mnote_dump(image);

        unsigned char *outbuf = NULL;
        unsigned int outsz = 0;
        exif_data_save_data(image, &outbuf, &outsz);
        free(outbuf);

        exif_data_fix(image);
        exif_data_unref(image);
    }

    free(buf);
    return 0;
}