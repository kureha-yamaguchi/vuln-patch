#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>

// Build a minimal Exif/TIFF container whose MakerNote (tag 0x927C) is
// Fuji-identified ("FUJIFILM\x..." header + 4-byte IFD offset), and whose
// MAKE tag reads "FUJIFILM". The fuzzer owns the embedded long offset, the
// tag count and the entry bytes spliced into the MakerNote body.
//
// Returns a heap buffer (caller frees) of the assembled blob, length in *out_len.
static unsigned char *build_fuji_blob(const uint8_t *data, size_t size,
                                      size_t *out_len) {
    // Layout (Intel byte order):
    //   [0..5]   "Exif\0\0"
    //   [6..]    TIFF: "II" 0x2a00 <IFD0 off=8>
    //   IFD0 @ 14: count=2
    //     entry0: tag=0x010F (Make) ASCII, comps=9, off-> "FUJIFILM\0"
    //     entry1: tag=0x927C (MakerNote) UNDEFINED, comps=mnlen, off-> mnote
    //   next-IFD = 0
    //   Make string region
    //   MakerNote region: "FUJIFILM" <2 pad> <4-byte long: fuzzer offset>
    //                     then fuzzer-controlled count/entry bytes
    //
    // All multibyte values little-endian.

    const char make_str[] = "FUJIFILM";          // 9 bytes incl NUL
    const size_t make_len = sizeof(make_str);     // 9

    // MakerNote body: "FUJIFILM" (8) + 2 pad bytes + 4-byte ifd-offset-into-mnote
    // + remaining fuzzer bytes as the entry/count payload.
    // The fuji loader computes: datao = 6 + n->offset; datao += get_long(buf+datao+8)
    // Here n->offset points at the start of the mnote within the TIFF stream,
    // so buf+datao+8 is the 4-byte long at mnote[8..11] -> fuzzer owned.
    unsigned char fuji_hdr[12];
    memcpy(fuji_hdr, "FUJIFILM", 8);
    // bytes 8..11: the long offset read by the loader -> carve from fuzz input
    uint32_t mn_off = 0x0000000C; // default points just past header
    if (size >= 4) {
        mn_off = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                 ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    }
    fuji_hdr[8]  = (unsigned char)(mn_off & 0xff);
    fuji_hdr[9]  = (unsigned char)((mn_off >> 8) & 0xff);
    fuji_hdr[10] = (unsigned char)((mn_off >> 16) & 0xff);
    fuji_hdr[11] = (unsigned char)((mn_off >> 24) & 0xff);

    // The payload following the header is fuzzer-owned (tag count + entries).
    // Give the fuzzer the whole remainder; cap to keep per-input work small.
    size_t pay_off = (size >= 4) ? 4 : 0;
    size_t pay_len = (size > pay_off) ? (size - pay_off) : 0;
    if (pay_len > 4096) pay_len = 4096;

    size_t mn_len = sizeof(fuji_hdr) + pay_len;
    if (mn_len < 16) mn_len = 16; // ensure some room

    // Assemble TIFF.
    // Offsets are relative to start of TIFF ("II" at blob[6]).
    const size_t tiff_base = 6;
    const size_t ifd0_off  = 8;                 // IFD0 at tiff+8
    // IFD0: 2 bytes count + 2*12 entries + 4 next = 30 bytes -> ends at 8+2+24+4=38
    const size_t ifd_end   = ifd0_off + 2 + 2 * 12 + 4; // 38
    const size_t make_data_off = ifd_end;              // 38
    const size_t mn_data_off   = make_data_off + make_len; // 38+9=47

    size_t tiff_len = mn_data_off + mn_len;
    size_t total = tiff_base + tiff_len;

    unsigned char *blob = (unsigned char *)calloc(1, total + 1);
    if (!blob) { *out_len = 0; return nullptr; }

    memcpy(blob, "Exif\0\0", 6);
    unsigned char *t = blob + tiff_base;

    // TIFF header
    t[0] = 'I'; t[1] = 'I';
    t[2] = 0x2a; t[3] = 0x00;
    t[4] = (unsigned char)(ifd0_off & 0xff);
    t[5] = (unsigned char)((ifd0_off >> 8) & 0xff);
    t[6] = 0; t[7] = 0;

    unsigned char *ifd = t + ifd0_off;
    // count = 2
    ifd[0] = 2; ifd[1] = 0;
    unsigned char *e = ifd + 2;

    // entry0: Make (0x010F), format=2 (ASCII), comps=make_len, offset=make_data_off
    e[0] = 0x0F; e[1] = 0x01;
    e[2] = 0x02; e[3] = 0x00;
    e[4] = (unsigned char)(make_len & 0xff); e[5] = (unsigned char)((make_len >> 8) & 0xff);
    e[6] = 0; e[7] = 0;
    e[8]  = (unsigned char)(make_data_off & 0xff);
    e[9]  = (unsigned char)((make_data_off >> 8) & 0xff);
    e[10] = (unsigned char)((make_data_off >> 16) & 0xff);
    e[11] = (unsigned char)((make_data_off >> 24) & 0xff);
    e += 12;

    // entry1: MakerNote (0x927C), format=7 (UNDEFINED), comps=mn_len, offset=mn_data_off
    e[0] = 0x7C; e[1] = 0x92;
    e[2] = 0x07; e[3] = 0x00;
    e[4] = (unsigned char)(mn_len & 0xff);  e[5] = (unsigned char)((mn_len >> 8) & 0xff);
    e[6] = (unsigned char)((mn_len >> 16) & 0xff); e[7] = (unsigned char)((mn_len >> 24) & 0xff);
    e[8]  = (unsigned char)(mn_data_off & 0xff);
    e[9]  = (unsigned char)((mn_data_off >> 8) & 0xff);
    e[10] = (unsigned char)((mn_data_off >> 16) & 0xff);
    e[11] = (unsigned char)((mn_data_off >> 24) & 0xff);
    e += 12;

    // next IFD offset = 0
    e[0] = 0; e[1] = 0; e[2] = 0; e[3] = 0;

    // Make string
    memcpy(t + make_data_off, make_str, make_len);

    // MakerNote body
    memcpy(t + mn_data_off, fuji_hdr, sizeof(fuji_hdr));
    if (pay_len) memcpy(t + mn_data_off + sizeof(fuji_hdr), data + pay_off, pay_len);

    *out_len = total;
    return blob;
}

// Metamorphic oracle on exif_array_set_byte_order: converting a buffer of
// SHORT values INTEL->MOTOROLA->INTEL must be the identity. This exercises
// exif_get_sshort via a route the parser-driven harnesses do not take, and
// reports wrong-output (not just crash) evidence.
static void oracle_array_byte_order(const uint8_t *data, size_t size) {
    // Need at least a few bytes to form SHORT values.
    size_t n_shorts = size / 2;
    if (n_shorts == 0) return;
    if (n_shorts > 512) n_shorts = 512;
    size_t bytes = n_shorts * 2;

    unsigned char *orig = (unsigned char *)malloc(bytes);
    unsigned char *work = (unsigned char *)malloc(bytes);
    if (!orig || !work) { free(orig); free(work); return; }
    memcpy(orig, data, bytes);
    memcpy(work, data, bytes);

    // round-trip: II -> MM -> II
    exif_array_set_byte_order(EXIF_FORMAT_SHORT, work, (unsigned int)n_shorts,
                              EXIF_BYTE_ORDER_INTEL, EXIF_BYTE_ORDER_MOTOROLA);
    exif_array_set_byte_order(EXIF_FORMAT_SHORT, work, (unsigned int)n_shorts,
                              EXIF_BYTE_ORDER_MOTOROLA, EXIF_BYTE_ORDER_INTEL);

    if (memcmp(orig, work, bytes) != 0) {
        fprintf(stderr,
                "[oracle:array_byte_order_roundtrip] II->MM->II not identity "
                "for %zu SHORT value(s)\n", n_shorts);
        free(orig); free(work);
        std::abort();
    }
    free(orig);
    free(work);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- Route 1 (NEW): synthesize a Fuji-identified MakerNote container and
    // drive it through exif_data_new_from_data so the Fuji loader
    // (exif_mnote_data_fuji_load) parses fuzzer-owned offset/count/entries.
    // This is the primary explored path on the fixed build.
    {
        size_t blen = 0;
        unsigned char *blob = build_fuji_blob(data, size, &blen);
        if (blob && blen) {
            ExifData *ed = exif_data_new_from_data(blob, (unsigned int)blen);
            if (ed) {
                // Walk MakerNote values to drive mnote_fuji_entry_get_value,
                // another route-in to exif_get_sshort.
                ExifMnoteData *mn = exif_data_get_mnote_data(ed);
                if (mn) {
                    int num = exif_mnote_data_count(mn);
                    for (int i = 0; i < num; ++i) {
                        char vbuf[1024];
                        exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                    }
                }
                exif_data_unref(ed);
            }
        }
        free(blob);
    }

    // --- Route 2 (NEW uncovered function): metamorphic oracle through
    // exif_array_set_byte_order -> exif_get_sshort. No sanitizer checks this
    // relation; a fix that corrupted conversion would be caught here.
    oracle_array_byte_order(data, size);

    // --- Anchor: feed the recorded PoC bytes to the API exactly as the
    // reference harness does, preserving the seed's byte-to-API mapping so the
    // first-input PoC still reaches the original site on the vulnerable build.
    ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
    if (image) {
        exif_data_get_mnote_data(image);
        exif_data_fix(image);
        exif_data_unref(image);
    }

    return 0;
}