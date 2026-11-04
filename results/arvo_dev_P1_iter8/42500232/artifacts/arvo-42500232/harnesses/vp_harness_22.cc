#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// Build an Apple iOS MakerNote-bearing EXIF blob, carving the H1-relevant
// fields (maker-note offset, byte order, tcount, per-entry format/components/
// data-offset) from the fuzz input so the fuzzer can drive the unchecked
// offset-relative reads in exif_mnote_data_apple_load.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // The reference harness maps (data,size) straight into exif_data_new_from_data.
    // We keep that mapping as the primary driver so the recorded PoC remains a
    // valid seed, and ALSO synthesize an Apple-dialect container from the fuzz
    // bytes to start the fuzzer inside the right branch.

    // --- Route A: synthesized Apple maker-note container (H1 driver) ---
    // Layout we emit:
    //   "Exif\0\0"                      (6 bytes EXIF header)
    //   "II*\0" <ifd0-offset:4>         (TIFF header, 8 bytes) -> ifd0 at 8
    //   IFD0: count=1
    //     entry: tag=0x927c (MakerNote), format=UNDEFINED(7), count=N, valueoff
    //   next-IFD = 0
    //   MakerNote data block:
    //     "Apple iOS\0\0\0"            (12 bytes)
    //     byte-order marker "II"/"MM"  (2 bytes)  at makernote+12
    //     tcount                       (2 bytes)  at makernote+14
    //     entries ...
    // d->offset is set from the MakerNote entry's offset within the TIFF data
    // (relative to EXIF header + 6). exif_mnote_data_apple_load then computes
    // ofs = d->offset + 6 and reads buf[ofs+12..]. We let the fuzzer own the
    // per-entry format/components/data-offset so dsize/dofs go out of range.

    if (size >= 8) {
        // Carve control fields from the fuzz input.
        unsigned int cursor = 0;
        auto take = [&](unsigned int n) -> unsigned int {
            unsigned int v = 0;
            for (unsigned int i = 0; i < n; ++i) {
                v |= (unsigned int)(cursor < size ? data[cursor] : 0) << (8 * i);
                ++cursor;
            }
            return v;
        };

        unsigned char order_is_mm = (unsigned char)(take(1) & 1); // "II" or "MM"
        unsigned int tcount = take(2) & 0xff; // keep small so allocation is cheap but offsets wild
        if (tcount == 0) tcount = 1;

        // Per-entry fields (we reuse one template, fuzzer-controlled).
        unsigned int e_tag        = take(2);
        unsigned int e_format     = take(2);
        unsigned int e_components = take(4);
        unsigned int e_dataoff    = take(4);

        // We build a maker-note body: 12-byte id + 2 order + 2 tcount + tcount*12 entries.
        // Place the maker-note block at a fuzzer-chosen offset after the IFD so
        // d->offset (relative to TIFF data) varies.

        // Fixed small IFD0 with a single MakerNote entry.
        // TIFF data region (after "Exif\0\0") begins with "II*\0".
        // Everything below is offsets relative to the start of TIFF data.

        const unsigned int tiff_hdr = 8;           // "II*\0" + ifd0off
        const unsigned int ifd0_off = tiff_hdr;    // IFD0 right after TIFF header
        // IFD0: 2 (count) + 12 (one entry) + 4 (next ifd) = 18
        const unsigned int ifd0_size = 2 + 12 + 4;
        const unsigned int mnote_off = ifd0_off + ifd0_size; // maker-note block start (TIFF-relative)

        // Maker-note body size.
        const unsigned int mn_id_len = 12;                 // "Apple iOS\0\0\0"
        unsigned int mn_entries_bytes = tcount * 12;
        unsigned int mn_body = mn_id_len + 2 /*order*/ + 2 /*tcount*/ + mn_entries_bytes;

        // Extra padding so some in-range data references are satisfiable, and
        // some are not (the fuzzer drives e_dataoff past the end).
        unsigned int tail_pad = (take(2) & 0x3ff);

        unsigned int tiff_total = mnote_off + mn_body + tail_pad;
        unsigned int total = 6 /*EXIF hdr*/ + tiff_total;

        if (total >= 6 + 22 && total < (1u << 20)) {
            unsigned char *blob = (unsigned char *)malloc(total);
            if (blob) {
                memset(blob, 0, total);

                // EXIF header
                memcpy(blob, "Exif\0\0", 6);
                unsigned char *tiff = blob + 6;

                ExifByteOrder bo = order_is_mm ? EXIF_BYTE_ORDER_MOTOROLA
                                               : EXIF_BYTE_ORDER_INTEL;

                // Helper writers within TIFF data.
                auto w16 = [&](unsigned int off, unsigned int v) {
                    if (bo == EXIF_BYTE_ORDER_MOTOROLA) {
                        tiff[off]   = (unsigned char)((v >> 8) & 0xff);
                        tiff[off+1] = (unsigned char)(v & 0xff);
                    } else {
                        tiff[off]   = (unsigned char)(v & 0xff);
                        tiff[off+1] = (unsigned char)((v >> 8) & 0xff);
                    }
                };
                auto w32 = [&](unsigned int off, unsigned int v) {
                    if (bo == EXIF_BYTE_ORDER_MOTOROLA) {
                        tiff[off]   = (unsigned char)((v >> 24) & 0xff);
                        tiff[off+1] = (unsigned char)((v >> 16) & 0xff);
                        tiff[off+2] = (unsigned char)((v >> 8) & 0xff);
                        tiff[off+3] = (unsigned char)(v & 0xff);
                    } else {
                        tiff[off]   = (unsigned char)(v & 0xff);
                        tiff[off+1] = (unsigned char)((v >> 8) & 0xff);
                        tiff[off+2] = (unsigned char)((v >> 16) & 0xff);
                        tiff[off+3] = (unsigned char)((v >> 24) & 0xff);
                    }
                };

                // TIFF header
                if (bo == EXIF_BYTE_ORDER_MOTOROLA)
                    memcpy(tiff, "MM\0*", 4);
                else
                    memcpy(tiff, "II*\0", 4);
                w32(4, ifd0_off);

                // IFD0: one entry
                w16(ifd0_off, 1);
                unsigned int e0 = ifd0_off + 2;
                w16(e0 + 0, 0x927c);               // MakerNote tag
                w16(e0 + 2, 7);                     // format UNDEFINED
                w32(e0 + 4, mn_body);              // component count = maker-note length
                w32(e0 + 8, mnote_off);           // value offset -> maker-note block
                w32(ifd0_off + 2 + 12, 0);        // next IFD = 0

                // Maker-note block: Apple identifier
                memcpy(tiff + mnote_off, "Apple iOS\0\0\0", 12);

                // At mnote_off+12: byte-order marker that apple_load reads at ofs+12.
                // Note: d->offset == mnote_off, ofs = d->offset + 6, so apple_load
                // reads buf[ofs+12] == tiff[mnote_off + 6 + 12]. The library's
                // interpretation of these fixed offsets is what we exercise;
                // write a plausible order marker both where the ID sits and at
                // the library-expected position.
                unsigned int lib_ofs = mnote_off + 6; // apple_load's ofs (buf == tiff)
                if (lib_ofs + 16 <= tiff_total) {
                    tiff[lib_ofs + 12] = order_is_mm ? 'M' : 'I';
                    tiff[lib_ofs + 13] = order_is_mm ? 'M' : 'I';
                    w16(lib_ofs + 14, tcount);     // tcount read by apple_load

                    unsigned int entry_base = lib_ofs + 16;
                    for (unsigned int i = 0; i < tcount; ++i) {
                        unsigned int eo = entry_base + i * 12;
                        if (eo + 12 > tiff_total) break;
                        w16(eo + 0, e_tag + i);        // tag
                        w16(eo + 2, e_format);         // format (fuzzer-owned)
                        w32(eo + 4, e_components + i); // components (fuzzer-owned)
                        w32(eo + 8, e_dataoff);        // long data offset (fuzzer-owned)
                    }
                }

                // Drive the synthesized blob through the full public pipeline.
                ExifData *ed = exif_data_new_from_data(blob, total);
                if (ed) {
                    // Route NOT used by accepted harnesses in this combination:
                    // iterate maker-note entries and pull names + values, which
                    // re-reads entry->data/entry->size produced by the overflow
                    // path in apple_load.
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
                free(blob);
            }
        }
    }

    // --- Route B: pass-through of the raw fuzz bytes (keeps the PoC a valid
    // seed and lets mutation explore the real container shape). ---
    {
        ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
        if (image) {
            ExifMnoteData *mn = exif_data_get_mnote_data(image);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num; ++i) {
                    char buf[256];
                    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
                }
            }
            exif_data_unref(image);
        }
    }

    return 0;
}