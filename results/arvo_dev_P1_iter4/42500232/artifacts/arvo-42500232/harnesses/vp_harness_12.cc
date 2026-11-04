#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// H2: drive exif_mnote_data_apple_load with an Apple MakerNote whose inner
// byte-order bytes are 'MM' (Motorola / big-endian), so the MOTOROLA branch of
// exif_get_sshort is exercised instead of the PoC's INTEL branch. The outer
// EXIF/TIFF container and 'Apple iOS\0' maker-note tag are emitted here; the
// fuzzer owns offset_mnote (the maker-note entry's value-offset field) and the
// inner tcount, so the overflow condition is driven by the fuzz bytes.
//
// We build a well-formed TIFF header + IFD0 with a single MakerNote entry
// (tag 0x927c, format UNDEFINED, components = N, value-offset = fuzz-controlled).
// The MakerNote body starts with "Apple iOS\0\0\0" so exif_mnote_data_apple_identify
// matches, then at offset+6+12..13 we place 'M','M'. tcount at offset+6+14..15
// comes from the fuzzer.

static const unsigned char kExifHeader[6] = {'E','x','i','f',0,0};
static const char kAppleSig[] = "Apple iOS";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    // ---- Route A: build an Apple MakerNote (Motorola inner order) container ----
    // Carve the two controlling fields from the fuzz input.
    // byte 0,1 : maker-note value-offset (offset_mnote) low 16 bits
    // byte 2,3 : inner tcount (big-endian, since inner order will be MM)
    if (size >= 4) {
        unsigned int mnote_valoff = ((unsigned int)data[0]) | ((unsigned int)data[1] << 8);
        unsigned int inner_tcount = ((unsigned int)data[2] << 8) | ((unsigned int)data[3]);
        const uint8_t *payload = data + 4;
        size_t payload_sz = size - 4;

        // Layout of the TIFF stream (after the "Exif\0\0" header):
        //   [0..1]   byte order "II"
        //   [2..3]   0x002a
        //   [4..7]   IFD0 offset = 8
        //   [8..9]   entry count = 1
        //   [10..21] entry: tag(2) fmt(2) comp(4) valoff(4)
        //   [22..25] next IFD offset = 0
        //   [26...]  MakerNote body
        //
        // The MakerNote body is addressed by interpret_maker_note as d+offset_mnote.
        // We make the maker-note entry's value point at the MakerNote body, and
        // additionally inject a fuzz-controlled d->offset by setting the entry's
        // value-offset; libexif computes offset_mnote from that.

        // Build MakerNote body: "Apple iOS\0\0\0" then inner order & tcount.
        // Body layout as read by apple_load: ofs = d->offset + 6.
        //   buf[ofs+12], buf[ofs+13] = inner order
        //   buf[ofs+14], buf[ofs+15] = tcount
        // The leading 12 bytes contain the "Apple iOS" signature.
        unsigned char mnbody[64];
        memset(mnbody, 0, sizeof(mnbody));
        memcpy(mnbody, kAppleSig, strlen(kAppleSig)); // 9 bytes + NULs
        // inner byte order = 'MM' at body[12..13]
        mnbody[12] = 'M';
        mnbody[13] = 'M';
        // inner tcount (big-endian) at body[14..15]
        mnbody[14] = (unsigned char)((inner_tcount >> 8) & 0xff);
        mnbody[15] = (unsigned char)(inner_tcount & 0xff);

        const unsigned int tiff_prefix = 26; // bytes before MakerNote body
        unsigned int total = 6 /*Exif*/ + tiff_prefix + (unsigned int)sizeof(mnbody);
        // append some extra payload bytes so dsize/dofs reads may land in-buffer sometimes
        unsigned int extra = (unsigned int)(payload_sz > 128 ? 128 : payload_sz);
        total += extra;

        unsigned char *buf = (unsigned char *)malloc(total);
        if (buf) {
            unsigned int p = 0;
            memcpy(buf + p, kExifHeader, 6); p += 6;

            unsigned int tiff0 = p; // start of TIFF ("II...")
            buf[p++] = 'I'; buf[p++] = 'I';         // outer order INTEL
            buf[p++] = 0x2a; buf[p++] = 0x00;       // 0x002a little-endian
            // IFD0 offset = 8 (relative to tiff0)
            buf[p++] = 0x08; buf[p++] = 0x00; buf[p++] = 0x00; buf[p++] = 0x00;
            // entry count = 1
            buf[p++] = 0x01; buf[p++] = 0x00;
            // entry: tag 0x927c (MakerNote)
            buf[p++] = 0x7c; buf[p++] = 0x92;
            // format = 7 (UNDEFINED)
            buf[p++] = 0x07; buf[p++] = 0x00;
            // components (count) of the maker-note blob = sizeof(mnbody)+extra
            unsigned int comp = (unsigned int)sizeof(mnbody) + extra;
            buf[p++] = (unsigned char)(comp & 0xff);
            buf[p++] = (unsigned char)((comp >> 8) & 0xff);
            buf[p++] = (unsigned char)((comp >> 16) & 0xff);
            buf[p++] = (unsigned char)((comp >> 24) & 0xff);
            // value-offset: where the maker-note blob lives, relative to tiff0.
            // The blob actually starts at tiff_prefix (=26) within the TIFF stream.
            // But we XOR-in the fuzzer's mnote_valoff into the low 16 bits so the
            // fuzzer can drive d->offset (offset_mnote) out of range.
            unsigned int blob_off = tiff_prefix ^ (mnote_valoff & 0xffff);
            buf[p++] = (unsigned char)(blob_off & 0xff);
            buf[p++] = (unsigned char)((blob_off >> 8) & 0xff);
            buf[p++] = (unsigned char)((blob_off >> 16) & 0xff);
            buf[p++] = (unsigned char)((blob_off >> 24) & 0xff);
            // next IFD offset = 0
            buf[p++] = 0x00; buf[p++] = 0x00; buf[p++] = 0x00; buf[p++] = 0x00;

            // MakerNote body
            memcpy(buf + p, mnbody, sizeof(mnbody)); p += (unsigned int)sizeof(mnbody);
            if (extra) { memcpy(buf + p, payload, extra); p += extra; }

            ExifData *ed = exif_data_new_from_data(buf, p);
            if (ed) {
                // Exercise the maker-note value extraction (reaches the load path
                // and mnote entry get_value for Motorola inner order).
                ExifMnoteData *mn = exif_data_get_mnote_data(ed);
                if (mn) {
                    int num = exif_mnote_data_count(mn);
                    for (int i = 0; i < num; ++i) {
                        char vbuf[256];
                        exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                    }
                }
                exif_data_unref(ed);
            }
            free(buf);
        }
    }

    // ---- Route B: drive the SAME raw fuzz bytes through the streaming loader ----
    // exif_loader_get_data is a distinct public entry into exif_data_load_data
    // (not reached via exif_data_new_from_data). This keeps the PoC bytes-to-API
    // mapping (raw data) and opens a new route into the maker-note load region.
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            exif_loader_write(loader, (unsigned char *)data, (unsigned int)size);
            ExifData *ed = exif_loader_get_data(loader);
            if (ed) {
                ExifMnoteData *mn = exif_data_get_mnote_data(ed);
                if (mn) {
                    int num = exif_mnote_data_count(mn);
                    for (int i = 0; i < num; ++i) {
                        char vbuf[256];
                        exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                    }
                }
                exif_data_unref(ed);
            }
            exif_loader_unref(loader);
        }
    }

    return 0;
}