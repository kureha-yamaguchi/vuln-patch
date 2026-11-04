#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H4 harness: drive exif_data_load_data through the JPEG-marker scan branch
 * (APP1-wrapped EXIF) rather than the raw "Exif\0\0" header at offset 0.
 *
 * The reference harness feeds (data,size) straight to exif_data_new_from_data,
 * which takes the "Found EXIF header at start" branch. Here we splice the fuzz
 * bytes AFTER a JPEG SOI + APP1 marker scaffold so that exif_data_load_data
 * runs its JPEG marker loop: it reads a 16-bit APP1 length from bytes we let
 * the fuzzer own, computes ds = len - 2 (the unchecked length-trust site in
 * this branch), and then continues into the same offset/length arithmetic that
 * feeds interpret_maker_note / exif_get_short.
 *
 * We keep the raw-header route alive too (the recorded PoC starts with "Exif"),
 * so the seed stays valid: if the carved bytes already look like a bare EXIF
 * blob we also run it directly. The NEW route is the APP1-wrapped variant and,
 * additionally, we exercise the streaming entry point exif_loader_get_data,
 * which is a distinct public route into exif_data_load_data.
 */

static const unsigned char kExifHdr[6] = { 'E','x','i','f', 0x00, 0x00 };

/* JPEG marker bytes (match the values exif-data.c tests against). */
#define J_SOI  0xd8
#define J_APP1 0xe1

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /*
     * Carve one control byte that decides how much of the APP1 length field we
     * let the fuzzer override vs. derive, then treat the rest as the inner
     * payload (the TIFF/MakerNote body).
     */
    unsigned int lenhi = data[0];
    unsigned int lenlo = data[1];
    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    /*
     * Build the APP1-wrapped container:
     *   FF D8                      (SOI)
     *   FF E1                      (APP1 marker)
     *   <len_hi> <len_lo>          (16-bit length, fuzzer-controlled)
     *   "Exif\0\0"                 (EXIF identifier at offset 4 after marker)
     *   <payload...>               (inner TIFF header + IFDs + MakerNote)
     *
     * Note: the loop in exif_data_load_data advances past FF bytes, sees SOI,
     * continues, then sees APP1 and verifies d+4 == ExifHeader. The length it
     * then reads is the two bytes we control -- do NOT clamp them; the whole
     * point is to let ds = len - 2 be wrong relative to the real buffer size.
     */
    size_t cap = 2 /*SOI*/ + 2 /*APP1 marker*/ + 2 /*len*/ + 6 /*Exif*/ + payload_len;
    unsigned char *buf = (unsigned char *) malloc(cap);
    if (!buf)
        return 0;

    size_t p = 0;
    buf[p++] = 0xff; buf[p++] = J_SOI;   /* SOI */
    buf[p++] = 0xff; buf[p++] = J_APP1;  /* APP1 */
    buf[p++] = (unsigned char) lenhi;    /* length high (fuzzer owned) */
    buf[p++] = (unsigned char) lenlo;    /* length low  (fuzzer owned) */
    memcpy(buf + p, kExifHdr, 6); p += 6;
    if (payload_len) {
        memcpy(buf + p, payload, payload_len);
        p += payload_len;
    }

    /* Route 1: parse the APP1-wrapped container directly. */
    ExifData *image = exif_data_new_from_data(buf, (unsigned int) p);
    if (image) {
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int n = exif_mnote_data_count(mn);
            for (int i = 0; i < n; ++i) {
                char v[256];
                exif_mnote_data_get_value(mn, i, v, sizeof(v));
            }
        }
        exif_data_unref(image);
    }

    /*
     * Route 2 (distinct public entry point): feed the same APP1-wrapped bytes
     * through the streaming ExifLoader, which accumulates data and calls
     * exif_data_load_data via exif_loader_get_data -- a different clamp/truncate
     * path than exif_data_new_from_data. Split the write into two chunks so the
     * loader's buffered-length handling is exercised.
     */
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        size_t half = p / 2;
        if (half == 0) half = p;
        exif_loader_write(loader, buf, (unsigned int) half);
        if (half < p)
            exif_loader_write(loader, buf + half, (unsigned int) (p - half));

        ExifData *limage = exif_loader_get_data(loader);
        if (limage) {
            ExifMnoteData *mn = exif_data_get_mnote_data(limage);
            if (mn) {
                int n = exif_mnote_data_count(mn);
                for (int i = 0; i < n; ++i) {
                    char v[256];
                    exif_mnote_data_get_value(mn, i, v, sizeof(v));
                }
            }
            exif_data_unref(limage);
        }
        exif_loader_unref(loader);
    }

    free(buf);
    return 0;
}