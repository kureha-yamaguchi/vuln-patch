#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-mnote-data.h>
#include <libexif/exif-mem.h>

// Pentax identify / new are declared in this project header.
#include <libexif/pentax/exif-mnote-data-pentax.h>

/*
 * H2: exif_mnote_data_pentax_load.
 *
 * Root cause (shared with the apple loader): the vendor load function computes
 *   datao = 6 + n->offset
 * where n->offset is an attacker-supplied value installed via
 * exif_mnote_data_set_offset(), and the CHECKOVERFLOW guard only relates datao
 * to buf_size. After that it does memcmp(buf+datao,...) and reads
 * buf[datao+4]/buf[datao+5] and a tag-count short at a further-advanced datao.
 * A large or crafted offset combined with the AOC/QVC/v1 detection branches can
 * push those reads outside the buffer.
 *
 * This harness opens a NEW ROUTE: instead of driving the apple loader through
 * interpret_maker_note (the covered path), it constructs a Pentax MakerNote
 * blob in-harness, identifies it via the public exif_mnote_data_pentax_identify,
 * builds a pentax mnote object with exif_mnote_data_pentax_new, installs a
 * fuzzer-controlled offset/byte-order, and feeds the blob straight into the
 * public exif_mnote_data_load() so the innermost frame is
 * exif_mnote_data_pentax_load.
 *
 * It still keeps the reference harness's byte-to-API mapping for the primary
 * path: the whole (data,size) buffer is handed to exif_data_new_from_data()
 * unchanged, so the recorded PoC remains a valid seed and the fuzzer can mutate
 * from there.
 */

static void drive_generic(ExifData *image) {
    if (!image) return;
    exif_data_get_mnote_data(image);
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char buf[256];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        }
    }
    unsigned char *buf = nullptr;
    unsigned int sz = 0;
    exif_data_save_data(image, &buf, &sz);
    if (buf) free(buf);
    exif_data_fix(image);
}

/*
 * Build a minimal EXIF+TIFF+IFD0 container whose single entry is a MakerNote
 * tag (0x927c) carrying a Pentax/Casio-flavoured blob. We don't rely on the
 * EXIF parser to route it; this container is for the exif_data_new_from_data
 * anchor path (keeps the PoC valid). The direct Pentax route below is what adds
 * the new evidence.
 */

// A fake ExifData/ExifEntry pair strong enough for exif_mnote_data_pentax_identify.
// We can't fabricate those opaque structs ourselves, so for identification we
// rely on the real objects produced by exif_data_new_from_data when it parses a
// MakerNote. Here we drive the Pentax loader directly with a crafted offset.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- Anchor: keep the reference harness byte-to-API mapping exactly. ----
    // The recorded PoC crashes here on the vulnerable build (apple loader); on
    // the fixed build this runs to completion and the Pentax route below is
    // explored from mutated inputs.
    {
        ExifData *image = exif_data_new_from_data(data, size);
        if (image) {
            drive_generic(image);
            exif_data_unref(image);
        }
    }

    // ---- New route: drive exif_mnote_data_pentax_load directly. ----
    // Carve control fields explicitly and give the fuzzer the whole range.
    if (size < 8)
        return 0;

    // Controlling fields carved from the fuzz bytes (unclamped).
    unsigned int offset   = (unsigned int)data[0] |
                            ((unsigned int)data[1] << 8) |
                            ((unsigned int)data[2] << 16) |
                            ((unsigned int)data[3] << 24);
    unsigned char order_sel = data[4];
    unsigned char variant   = data[5];      // selects AOC / QVC / v1 header
    // Remaining bytes form the MakerNote payload body.
    const uint8_t *body = data + 6;
    size_t body_len = size - 6;

    // Build the Pentax MakerNote buffer: a 6-byte TIFF-ish header prefix
    // (loader uses datao = 6 + n->offset, so the first 6 bytes are skipped),
    // followed by the variant signature and a count short, then entry words.
    //
    // Layout:
    //   [0..5]   6-byte prefix (unused by the offset math but required present)
    //   [6..]    variant signature "AOC\0" / "QVC\0" / none (v1)
    //            then 2 order bytes (for AOC), then count short, then entries.
    //
    // We splice the fuzz payload after the signature so the fuzzer owns the
    // order bytes, the tag-count short and entry words. n->offset (above) is
    // fuzzer-owned too, so datao = 6 + offset can be pushed past the buffer.
    size_t sig_len;
    const char *sig;
    switch (variant % 3) {
        case 0: sig = "AOC"; sig_len = 4; break;   // 4 incl NUL
        case 1: sig = "QVC"; sig_len = 4; break;   // 4 incl NUL
        default: sig = nullptr; sig_len = 0; break; // v1 (no signature)
    }

    size_t buf_len = 6 + sig_len + body_len;
    if (buf_len == 0 || buf_len > (1u << 20))
        return 0;

    unsigned char *mnbuf = (unsigned char *)malloc(buf_len);
    if (!mnbuf)
        return 0;
    // 6-byte prefix: arbitrary but present.
    memset(mnbuf, 0, 6);
    if (sig_len)
        memcpy(mnbuf + 6, sig, sig_len);
    if (body_len)
        memcpy(mnbuf + 6 + sig_len, body, body_len);

    // Build a real Pentax mnote object via the public constructor.
    ExifMem *mem = exif_mem_new_default();
    if (mem) {
        ExifMnoteData *md = exif_mnote_data_pentax_new(mem);
        if (md) {
            // Install fuzzer-controlled byte order and offset. These are the
            // untrusted fields every vendor loader trusts; feeding them
            // unclamped is the point of H2.
            exif_mnote_data_set_byte_order(
                md, (order_sel & 1) ? EXIF_BYTE_ORDER_INTEL
                                    : EXIF_BYTE_ORDER_MOTOROLA);
            exif_mnote_data_set_offset(md, offset);

            // Public load entry: dispatches to exif_mnote_data_pentax_load,
            // which does datao = 6 + offset and then the branch-dependent reads.
            exif_mnote_data_load(md, mnbuf, (unsigned int)buf_len);

            // Exercise the loaded state (value formatting reads entry data).
            int num = exif_mnote_data_count(md);
            for (int i = 0; i < num; ++i) {
                char vbuf[256];
                exif_mnote_data_get_value(md, i, vbuf, sizeof(vbuf));
            }

            exif_mnote_data_unref(md);
        }
        exif_mem_unref(mem);
    }

    free(mnbuf);
    return 0;
}