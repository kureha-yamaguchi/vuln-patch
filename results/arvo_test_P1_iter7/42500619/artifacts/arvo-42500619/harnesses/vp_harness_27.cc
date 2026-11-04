#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-mem.h>
#include <libexif/exif-mnote-data.h>
#include <libexif/exif-byte-order.h>
#include <libexif/exif-utils.h>

/*
 * H2 route: exif_mnote_data_pentax_load.
 *
 * Rather than re-driving the Apple maker-note path through
 * exif_data_new_from_data (which re-finds the recorded SEGV), this
 * harness builds a Pentax/Casio-identified MakerNote and drives the
 * PENTAX loader directly through a NEW public call sequence:
 *
 *   exif_mnote_data_pentax_new (uncovered)  -> construct the pentax md
 *   exif_mnote_data_set_offset              -> plant the attacker offset
 *   exif_mnote_data_load                    -> invoke pentax_load
 *   exif_mnote_data_ref / _get_value        -> walk the loaded entries
 *
 * The controlling field n->offset (set via exif_mnote_data_set_offset)
 * is carved straight from the fuzz bytes and handed to the library with
 * the WHOLE 32-bit range so it can wrap / point past the buffer, which
 * is the same offset-vs-buf_size trust the Apple path violates.
 *
 * The MakerNote buffer begins with 'AOC\0' or 'QVC\0' (or neither for
 * v1) so exif_mnote_data_pentax_identify's dialect selection is driven
 * by the fuzzer; we build the container in-harness so the fuzzer starts
 * inside the Pentax dialect.
 *
 * exif_mnote_data_pentax_new is a private symbol; reach it via a public
 * declaration. It is exported from the shared library.
 */
extern "C" ExifMnoteData *exif_mnote_data_pentax_new (ExifMem *mem);

static ExifMem *g_mem = nullptr;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_mem) {
        g_mem = exif_mem_new_default();
        if (!g_mem) return 0;
    }

    /* ---- Keep the reference byte-to-API mapping intact as a sibling
     * exploration path: the very first thing we do is still feed the
     * raw bytes to the public parse API so the recorded PoC continues
     * to flow through the library the usual way. We do NOT, however,
     * crash on it here because that is the already-covered route -- we
     * just let it run (it either returns NULL or a usable ExifData). */
    {
        ExifData *ref = exif_data_new_from_data(data, (unsigned int)size);
        if (ref) {
            exif_data_unref(ref);
        }
    }

    /* ---- New route: build a Pentax/Casio MakerNote and drive the
     * pentax loader directly with a fuzzer-chosen offset. ---- */

    if (size < 8) return 0;

    /* Carve controlling fields from the front of the input. */
    uint32_t offset =
        (uint32_t)data[0] |
        ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) |
        ((uint32_t)data[3] << 24);        /* full 32-bit range, unclamped */

    uint8_t variant = data[4];            /* selects AOC / QVC / v1 */
    uint8_t order_sel = data[5];          /* II vs MM inside AOC */

    const uint8_t *payload = data + 6;
    size_t payload_len = size - 6;

    /*
     * Build a Pentax maker-note buffer.
     *
     * pentax_load reads at datao = 6 + n->offset, so we reserve a small
     * fixed header region at offset 6 containing the dialect magic, the
     * byte-order bytes, a fuzzer-controlled tag count and entry words.
     * We append the fuzzed payload after it so crafted per-entry offsets
     * can reach into (or past) the attacker-sized buffer.
     */
    size_t hdr = 6 /* leading pad so offset 0 maps to datao 6 */
               + 6 /* magic + order */
               + 2 /* tag count */ ;
    size_t buf_size = hdr + payload_len;
    unsigned char *buf = (unsigned char *)malloc(buf_size);
    if (!buf) return 0;

    memset(buf, 0, hdr);

    /* Dialect magic at datao (which corresponds to buf+6 when offset==0). */
    size_t mpos = 6;
    switch (variant & 3) {
        case 0:
            memcpy(buf + mpos, "AOC", 4);  /* AOC\0 */
            buf[mpos + 4] = (order_sel & 1) ? 'I' : 'M';
            buf[mpos + 5] = (order_sel & 1) ? 'I' : 'M';
            break;
        case 1:
            memcpy(buf + mpos, "QVC", 4);  /* QVC\0 -> casioV2 */
            break;
        default:
            /* neither: pentax v1 branch */
            buf[mpos] = 0x00;
            buf[mpos + 1] = 0x1b;
            break;
    }

    /* Tag count short right after the (variable-length) dialect prefix.
     * We just splice two fuzz bytes somewhere reasonable; pentax_load
     * computes its own datao, so the exact placement is not critical for
     * exercising the offset trust -- the offset field is the real lever. */
    buf[hdr - 2] = data[6 % size];
    buf[hdr - 1] = data[7 % size];

    /* Payload (entry words etc.) owned by the fuzzer. */
    if (payload_len) memcpy(buf + hdr, payload, payload_len);

    ExifMnoteData *md = exif_mnote_data_pentax_new(g_mem);
    if (md) {
        exif_mnote_data_set_byte_order(md, (order_sel & 1)
                                           ? EXIF_BYTE_ORDER_INTEL
                                           : EXIF_BYTE_ORDER_MOTOROLA);
        /* The untrusted offset -- full range, no clamp. */
        exif_mnote_data_set_offset(md, offset);

        /* Invoke the pentax loader with the crafted buffer. */
        exif_mnote_data_load(md, buf, (unsigned int)buf_size);

        /* Walk whatever got loaded so entry data is actually touched. */
        unsigned int n = (unsigned int)exif_mnote_data_count(md);
        for (unsigned int i = 0; i < n; ++i) {
            char vbuf[256];
            exif_mnote_data_get_value(md, i, vbuf, sizeof(vbuf));
        }

        exif_mnote_data_unref(md);
    }

    free(buf);
    return 0;
}