#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>
#include <libexif/exif-mnote-data.h>

// Sibling-bug harness for the Apple MakerNote heap-buffer-overflow that
// surfaces in exif_get_sshort() via exif_mnote_data_apple_load().
//
// Root cause: exif_mnote_data_apple_load() computes a tag count and per-tag
// data offsets/sizes read from attacker-controlled bytes, then calls
// exif_get_short()/exif_get_long()/memcpy() on buf+ofs without ensuring that
// ofs..ofs+N stays inside buf_size. The "sanity check"
//     buf_size < 6 + 16 + tcount*6 + 4
// can overflow (tcount*6) and is anyway unrelated to the real per-entry
// strides of 12 bytes plus arbitrary dofs values. Any input that reaches the
// Apple MakerNote loader with an under-sized buffer relative to the declared
// tag count / data offsets is a sibling of the reported crash.
//
// Strategy:
//   (a) ANCHOR: pass (data,size) verbatim to exif_data_new_from_data(), the
//       same bytes-to-API mapping as the reference harness, so the recorded
//       PoC remains a valid seed and drives execution into the loader.
//   (b) EXPLORE: after the parse, exercise the MakerNote accessors and value
//       formatting paths that the reference harness also hits, PLUS drive the
//       data a SECOND time through the loader-based public entry point
//       (ExifLoader) so interpret_maker_note / exif_mnote_data_apple_load are
//       re-entered along a different call chain (exif_loader_get_data) that no
//       existing target reaches.
//   (c) ORACLE: exif_mnote_data_get_value() must never report a count that it
//       cannot then index without the library faulting; and the byte order
//       round-trip exif_get_short/exif_set_short must be an identity on any
//       well-formed implementation. A disagreement is reported via abort().

static void mnote_walk(ExifData *data) {
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (!mn)
        return;
    int num = exif_mnote_data_count(mn);
    // Oracle: count must be non-negative for any correct implementation.
    if (num < 0) {
        fprintf(stderr, "[oracle:mnote-count] negative MakerNote count %d\n", num);
        std::abort();
    }
    for (int i = 0; i < num; ++i) {
        char buf[1024];
        // Reading every advertised entry forces per-entry data access;
        // any OOB in the loader's memcpy'd entry buffers shows up here too.
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));

        unsigned int id = exif_mnote_data_get_id(mn, i);
        (void) exif_mnote_data_get_name(mn, i);
        (void) exif_mnote_data_get_title(mn, i);
        (void) exif_mnote_data_get_description(mn, i);
        (void) id;
    }
}

static void dump_value(ExifEntry *entry, void *user_data) {
    (void) user_data;
    char buf[1024];
    exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
    exif_content_foreach_entry(content, dump_value, user_data);
}

static void data_dump(ExifData *data) {
    exif_data_foreach_content(data, data_func, NULL);
}

// Metamorphic / invariant check on the exact primitive that faulted:
// exif_get_short must be an exact round-trip with exif_set_short for every
// 16-bit value under both byte orders. This is true for ANY correct
// implementation; a mismatch means the fix altered the primitive incorrectly.
static void check_short_roundtrip(const uint8_t *data, size_t size) {
    if (size < 2)
        return;
    // Derive a couple of representative values from the input.
    ExifShort vals[3];
    vals[0] = (ExifShort)((data[0] << 8) | data[1]);
    vals[1] = (ExifShort)(size & 0xffff);
    vals[2] = 0xBEEF;

    const ExifByteOrder orders[2] = { EXIF_BYTE_ORDER_INTEL,
                                      EXIF_BYTE_ORDER_MOTOROLA };
    for (int o = 0; o < 2; ++o) {
        for (int k = 0; k < 3; ++k) {
            unsigned char b[2] = { 0, 0 };
            exif_set_short(b, orders[o], vals[k]);
            ExifShort back = exif_get_short(b, orders[o]);
            if (back != vals[k]) {
                fprintf(stderr,
                        "[oracle:short-roundtrip] order=%d value=0x%04x "
                        "got 0x%04x\n",
                        orders[o], (unsigned) vals[k], (unsigned) back);
                std::abort();
            }
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // (c-pre) primitive invariant on the faulting helper itself.
    check_short_roundtrip(data, size);

    // (a) ANCHOR: identical bytes-to-API mapping as the reference harness.
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
        exif_data_get_mnote_data(image);
        data_dump(image);
        mnote_walk(image);

        unsigned char *outbuf = NULL;
        unsigned int outsz = 0;
        exif_data_save_data(image, &outbuf, &outsz);
        free(outbuf);

        exif_data_fix(image);
        exif_data_unref(image);
    }

    // (b) EXPLORE: re-enter the same parse / MakerNote interpretation path
    // through a DIFFERENT public entry point (the streaming loader), which
    // reaches exif_loader_get_data -> exif_data_load_data -> interpret_maker_note
    // -> exif_mnote_data_apple_load. Feed the data in two chunks so the
    // loader's incremental assembly logic is exercised, which can present a
    // differently-sized buffer to the Apple loader than the single-shot path.
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            if (size > 4) {
                size_t half = size / 2;
                exif_loader_write(loader, const_cast<unsigned char *>(data),
                                  (unsigned int) half);
                exif_loader_write(loader,
                                  const_cast<unsigned char *>(data + half),
                                  (unsigned int) (size - half));
            } else {
                exif_loader_write(loader, const_cast<unsigned char *>(data),
                                  (unsigned int) size);
            }
            ExifData *ld = exif_loader_get_data(loader);
            if (ld) {
                mnote_walk(ld);
                data_dump(ld);
                exif_data_unref(ld);
            }
            exif_loader_unref(loader);
        }
    }

    return 0;
}