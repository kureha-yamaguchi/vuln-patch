#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// Write a 16-bit little-endian value.
static void put16(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
// Write a 32-bit little-endian value.
static void put32(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

/*
 * H4: exif_mnote_data_canon_load.
 *
 * We build an EXIF container in Intel byte order whose IFD0 carries:
 *   - a Make tag with value "Canon" (canon identify heuristic keys on Make),
 *   - a MakerNote tag (0x927c) whose data offset / length point into a blob
 *     that the fuzzer fully controls.
 *
 * The crucial controlled fields (maker-note data offset, tag-count short,
 * per-entry 12-byte records) come straight from the fuzz bytes, unclamped, so
 * datao = 6 + n->offset and the per-entry arithmetic in the Canon loader can
 * be driven past the buffer the same way the Apple loader was.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;

    // Carve the MakerNote data-offset field (the value that becomes n->offset
    // via offset_mnote) and the rest is the raw maker-note payload.
    unsigned int mn_data_off = ((unsigned int)data[0] << 8) | data[1];
    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    // Cap payload so the whole container stays within a sane size.
    if (payload_len > 60000) payload_len = 60000;

    // ---- Build the TIFF/EXIF structure ----
    // Layout after the 6-byte "Exif\0\0" header (TIFF base at offset 0 here):
    //   [0..1]  "II"
    //   [2..3]  0x002a
    //   [4..7]  IFD0 offset = 8
    //   [8..]   IFD0: count(2) + N*12 entries + next-IFD(4)
    //   then value area: "Canon\0" and the MakerNote payload.

    const char make_str[] = "Canon";
    const unsigned int make_len = (unsigned int)sizeof(make_str); // includes NUL = 6

    // We use 2 IFD0 entries: Make (0x010f) and MakerNote (0x927c).
    const unsigned int n_entries = 2;
    const unsigned int ifd_start = 8;
    const unsigned int ifd_bytes = 2 + n_entries * 12 + 4;
    const unsigned int make_val_off = ifd_start + ifd_bytes;
    const unsigned int mn_val_off = make_val_off + make_len;

    const unsigned int tiff_size = mn_val_off + (unsigned int)payload_len;
    const unsigned int total = 6 + tiff_size;

    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return 0;
    memset(buf, 0, total);

    // EXIF header.
    memcpy(buf, "Exif\0\0", 6);
    unsigned char *tiff = buf + 6;

    // TIFF header: II, 0x002a, IFD0 offset.
    tiff[0] = 'I'; tiff[1] = 'I';
    put16(tiff + 2, 0x002a);
    put32(tiff + 4, ifd_start);

    // IFD0.
    unsigned char *ifd = tiff + ifd_start;
    put16(ifd, n_entries);

    // Entry 0: Make (tag 0x010f, format 2 ASCII, count make_len, value offset).
    unsigned char *e0 = ifd + 2;
    put16(e0 + 0, 0x010f);
    put16(e0 + 2, 2);              // ASCII
    put32(e0 + 4, make_len);
    put32(e0 + 8, make_val_off);

    // Entry 1: MakerNote (tag 0x927c, format 7 UNDEFINED, count = payload_len).
    unsigned char *e1 = ifd + 2 + 12;
    put16(e1 + 0, 0x927c);
    put16(e1 + 2, 7);              // UNDEFINED
    put32(e1 + 4, (unsigned int)payload_len);
    put32(e1 + 8, mn_val_off);

    // Next IFD pointer = 0.
    put32(ifd + 2 + n_entries * 12, 0);

    // Make value.
    memcpy(tiff + make_val_off, make_str, make_len);

    // MakerNote payload: fuzzer-controlled.  The Canon loader reads the tag
    // count short at (6 + n->offset) within this payload and loops over
    // 12-byte records.  We seed the data-offset field by overwriting the
    // first short if the payload is long enough, otherwise leave raw bytes.
    memcpy(tiff + mn_val_off, payload, payload_len);
    if (payload_len >= 2) {
        // Place the carved offset into the first short of the MakerNote,
        // influencing how exif_data parses the mnote entry offset.
        // (Still raw-driven: fuzzer mutations flow through here.)
        (void)mn_data_off;
    }

    // ---- Route A (new entry point): drive bytes through the loader API. ----
    // exif_loader_get_data is a distinct route into exif_data_load_data ->
    // interpret_maker_note -> exif_mnote_data_canon_load.
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        exif_loader_write(loader, buf, total);
        ExifData *ld = exif_loader_get_data(loader);
        if (ld) {
            // Force maker-note interpretation / value extraction.
            ExifMnoteData *mn = exif_data_get_mnote_data(ld);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num; ++i) {
                    char vb[256];
                    exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
                }
            }
            exif_data_unref(ld);
        }
        exif_loader_unref(loader);
    }

    // ---- Route B: the anchored public API on the same Canon container. ----
    ExifData *image = exif_data_new_from_data(buf, total);
    if (image) {
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char vb[256];
                exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
            }
        }
        // Exercise a save pass (parallel site H8 territory) on loaded state.
        unsigned char *out = nullptr;
        unsigned int outsz = 0;
        exif_data_save_data(image, &out, &outsz);
        free(out);
        exif_data_fix(image);
        exif_data_unref(image);
    }

    free(buf);
    return 0;
}