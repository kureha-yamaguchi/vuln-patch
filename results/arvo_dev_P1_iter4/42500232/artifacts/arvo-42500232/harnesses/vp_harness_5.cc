#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Extract all MakerNote tags (same deep-drive as reference harness) */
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

static void exercise(ExifData *image) {
    if (!image)
        return;
    exif_data_get_mnote_data(image);
    data_dump(image);
    mnote_dump(image);
    unsigned char *buf = NULL;
    unsigned int sz = 0;
    exif_data_save_data(image, &buf, &sz);
    free(buf);
    exif_data_fix(image);
    exif_data_unref(image);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /*
     * ANCHOR: feed the raw bytes to the public API EXACTLY as the reference
     * harness does. This keeps the recorded PoC (which begins with the 'Exif'
     * header) a valid seed: exif_data_load_data sees the EXIF header at the
     * start and runs the crashing maker-note path unchanged.
     */
    {
        ExifData *image = exif_data_new_from_data(data, size);
        exercise(image);
    }

    /*
     * EXPLORE (H4): drive the SAME fuzz bytes through the JPEG-marker scan
     * branch of exif_data_load_data. When the input does not begin with the
     * 'Exif' header, the loader scans for JPEG markers: 0xFFD8 (SOI),
     * 0xFFE1 (APP1), a 2-byte big-endian length, then 'Exif\0\0' + TIFF.
     *
     * We synthesize that wrapper here and splice the fuzz bytes (expected to
     * carry an inner TIFF/MakerNote body) in after the APP1 'Exif\0\0'. The
     * fuzzer owns the APP1 length field (carved from the first 2 bytes) so it
     * can drive len->ds = len-2 underflow/mismatch independently of the real
     * payload size -- exactly the field this site trusts without validating
     * against the true remaining buffer length.
     *
     * This exercises the alternate marker-scan branch that no accepted
     * harness has entered, before (and distinct from) the anchored raw path.
     */
    if (size >= 2) {
        /* Carve the attacker-controlled APP1 length from the fuzz bytes.
         * Do NOT clamp it to a "safe" value: give libFuzzer the whole range. */
        unsigned int app1_len = ((unsigned int)data[0] << 8) | data[1];

        /* Payload = the rest of the fuzz input, treated as inner EXIF body. */
        const uint8_t *payload = data + 2;
        size_t payload_size = size - 2;

        /* Wrapper layout:
         *   FF D8                 SOI
         *   FF E1                 APP1
         *   <len hi> <len lo>     2-byte length (attacker controlled)
         *   'Exif' 00 00          EXIF identifier the loader checks at d+4
         *   <payload...>          inner TIFF / MakerNote bytes
         */
        static const unsigned char exif_id[6] =
            { 'E', 'x', 'i', 'f', 0x00, 0x00 };

        size_t hdr = 2 /*SOI*/ + 2 /*APP1*/ + 2 /*len*/ + sizeof(exif_id);
        size_t total = hdr + payload_size;

        unsigned char *jpeg = (unsigned char *)malloc(total);
        if (jpeg) {
            size_t p = 0;
            jpeg[p++] = 0xFF; jpeg[p++] = 0xD8;          /* SOI   */
            jpeg[p++] = 0xFF; jpeg[p++] = 0xE1;          /* APP1  */
            jpeg[p++] = (unsigned char)(app1_len >> 8);  /* len hi (fuzzed) */
            jpeg[p++] = (unsigned char)(app1_len & 0xff);/* len lo (fuzzed) */
            memcpy(jpeg + p, exif_id, sizeof(exif_id));  /* 'Exif\0\0'      */
            p += sizeof(exif_id);
            if (payload_size)
                memcpy(jpeg + p, payload, payload_size); /* inner EXIF body */

            ExifData *image =
                exif_data_new_from_data(jpeg, (unsigned int)total);
            exercise(image);

            free(jpeg);
        }
    }

    return 0;
}