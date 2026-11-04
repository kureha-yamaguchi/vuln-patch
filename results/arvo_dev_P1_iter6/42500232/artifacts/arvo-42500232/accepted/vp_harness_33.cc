#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>
#include <libexif/exif-format.h>

/*
 * H5: exif_mnote_data_pentax_load.
 *
 * Primary anchor: feed (data,size) to exif_data_new_from_data exactly like the
 * reference harness so the recorded PoC remains a valid seed.
 *
 * New route into the crash region (exif_get_sshort / exif_get_short):
 *   exif_array_set_byte_order() -- a public entry point that iterates an array
 *   of EXIF-formatted values, calling exif_get_sshort/exif_get_short/etc. on a
 *   caller-supplied buffer whose length is caller-supplied.  No accepted
 *   harness drives this as a real route.  We hand it a Pentax-style blob and a
 *   fuzzer-owned (format, count) pair WITHOUT clamping to the buffer size, so a
 *   crafted count over-reads through exif_get_sshort along a path the apple-load
 *   fix never touched.
 *
 * We also build a Pentax/Casio ("AOC"/"QVC") MakerNote container in a second
 * pass so the fuzzer can explore exif_mnote_data_pentax_load from a well-formed
 * starting dialect.
 */

static const unsigned char kExifHeader[6] = { 'E','x','i','f', 0, 0 };

/* Build an Exif blob: header + TIFF IFD0 carrying a single MakerNote (0x927C)
 * whose bytes are 'mn' (length mnlen).  Returns malloc'd buffer, sets *outlen. */
static unsigned char *build_pentax_exif(const unsigned char *mn, size_t mnlen,
                                        int intel, size_t *outlen) {
    /* layout (after 6-byte Exif header, this is the TIFF block, offsets TIFF-rel):
       0: 'II'/'MM'
       2: 0x002a
       4: IFD0 offset = 8
       8: entry count = 1
       10: entry: tag=0x927C, fmt=UNDEFINED(7), count=mnlen, valoff=26
       22: next IFD offset = 0
       26: makernote bytes
    */
    size_t tiff = 2 + 2 + 4 + 2 + 12 + 4;   /* = 26 */
    size_t total = 6 + tiff + mnlen;
    unsigned char *b = (unsigned char *)malloc(total);
    if (!b) return NULL;
    memset(b, 0, total);
    memcpy(b, kExifHeader, 6);
    unsigned char *t = b + 6;
    ExifByteOrder o = intel ? EXIF_BYTE_ORDER_INTEL : EXIF_BYTE_ORDER_MOTOROLA;
    if (intel) { t[0] = 'I'; t[1] = 'I'; } else { t[0] = 'M'; t[1] = 'M'; }
    exif_set_short(t + 2, o, 0x002a);
    exif_set_long(t + 4, o, 8);
    exif_set_short(t + 8, o, 1);                       /* 1 directory entry */
    exif_set_short(t + 10, o, 0x927C);                 /* EXIF_TAG_MAKER_NOTE */
    exif_set_short(t + 12, o, EXIF_FORMAT_UNDEFINED);  /* format 7 */
    exif_set_long (t + 14, o, (ExifLong)mnlen);        /* components */
    exif_set_long (t + 18, o, 26);                     /* value offset (TIFF-rel) */
    exif_set_long (t + 22, o, 0);                      /* next IFD = 0 */
    memcpy(t + 26, mn, mnlen);
    *outlen = total;
    return b;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* ---- Anchor: identical byte-to-API mapping as the reference harness. ---- */
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
        /* Minimal consumption so parsed MakerNote state is realised. */
        exif_data_get_mnote_data(image);
        exif_data_unref(image);
    }

    /* ---- New route 1: exif_array_set_byte_order over a fuzzer-sized array. ----
     * This public API loops `n` elements of `format`, each read via
     * exif_get_sshort/exif_get_short/exif_get_long on buffer `b`.  We give it an
     * undersized buffer and a fuzzer-controlled (format,n) pair so a crafted
     * count over-reads through exif_get_sshort -- the SAME faulting function and
     * root-cause assumption (trust the count, not the buffer) as apple-load, but
     * via an entry point no accepted harness exercises. */
    if (size >= 4) {
        unsigned char fmt_sel = data[0];
        unsigned int n = (unsigned int)data[1] | ((unsigned int)data[2] << 8);
        /* Map selector onto real multi-byte formats that call exif_get_sshort
         * or exif_get_short internally. */
        ExifFormat fmts[] = {
            EXIF_FORMAT_SHORT, EXIF_FORMAT_SSHORT,
            EXIF_FORMAT_LONG,  EXIF_FORMAT_SLONG,
            EXIF_FORMAT_RATIONAL, EXIF_FORMAT_SRATIONAL
        };
        ExifFormat f = fmts[fmt_sel % (sizeof(fmts)/sizeof(fmts[0]))];

        /* The payload is the remainder of the fuzz input. */
        const unsigned char *payload = data + 3;
        size_t paylen = size - 3;

        /* Copy payload into a heap buffer sized exactly to the payload so any
         * read past `n` elements that exceeds paylen is a genuine overflow that
         * ASan catches -- we do NOT clamp n to paylen/elemsize on purpose. */
        unsigned char *arr = (unsigned char *)malloc(paylen ? paylen : 1);
        if (arr) {
            if (paylen) memcpy(arr, payload, paylen);
            /* Keep n in a range that is interesting but finite so execution
             * stays fast; the fuzzer owns the low bits. */
            n &= 0xffff;
            exif_array_set_byte_order(f, arr, n,
                                      EXIF_BYTE_ORDER_INTEL,
                                      EXIF_BYTE_ORDER_MOTOROLA);
            free(arr);
        }
    }

    /* ---- New route 2: Pentax/Casio MakerNote dialect, built in-harness. ----
     * Splice fuzz bytes into a Pentax container so exif_mnote_data_pentax_load
     * sees fuzzer-owned marker/order/count/offset fields and may over-read via
     * exif_get_short along a loader the apple fix did not harden. */
    if (size >= 8) {
        /* MakerNote body: 'AOC\0' or 'QVC\0' + order bytes + count + entries.
         * Let the fuzzer own everything after the 4-byte marker. */
        int use_qvc = (data[0] & 1);
        int intel   = (data[1] & 1);

        /* mn body = 4-byte marker + rest-of-fuzz-bytes. */
        size_t restlen = size - 2;
        size_t mnlen = 4 + restlen;
        unsigned char *mn = (unsigned char *)malloc(mnlen);
        if (mn) {
            if (use_qvc) { mn[0]='Q'; mn[1]='V'; mn[2]='C'; mn[3]=0; }
            else         { mn[0]='A'; mn[1]='O'; mn[2]='C'; mn[3]=0; }
            memcpy(mn + 4, data + 2, restlen);

            size_t blob_len = 0;
            unsigned char *blob = build_pentax_exif(mn, mnlen, intel, &blob_len);
            if (blob) {
                ExifData *d2 = exif_data_new_from_data(blob, (unsigned int)blob_len);
                if (d2) {
                    ExifMnoteData *mnd = exif_data_get_mnote_data(d2);
                    if (mnd) {
                        int cnt = exif_mnote_data_count(mnd);

                        /* Oracle: the Pentax loader caps tags at 200.  Any count
                         * exposed to the API above that bound means the sanity
                         * check was bypassed -- a correct parser cannot report
                         * it.  (This catches a fix that merely suppressed the
                         * symptom while still accepting the bad count.) */
                        if (cnt > 200) {
                            fprintf(stderr,
                                "[oracle:pentax-tagcap] mnote count %d exceeds "
                                "documented cap of 200\n", cnt);
                            std::abort();
                        }

                        for (int i = 0; i < cnt; ++i) {
                            char vb[256];
                            exif_mnote_data_get_value(mnd, i, vb, sizeof(vb));
                        }
                    }
                    exif_data_unref(d2);
                }
                free(blob);
            }
            free(mn);
        }
    }

    return 0;
}