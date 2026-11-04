#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstring>

// Helpers to emit little-endian integers.
static void put16le(unsigned char *p, unsigned v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32le(unsigned char *p, unsigned v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

/*
 * H1: exif_mnote_data_apple_load — drive the dsize>4 / memcpy branch.
 *
 * We construct a well-formed EXIF/TIFF container (Intel byte order) whose
 * IFD0 contains a single MakerNote tag (0x927c). The MakerNote value
 * begins with the Apple signature "Apple iOS\0\0\0" followed by a nested
 * II/MM header and a nested IFD. The fuzzer OWNS:
 *   - the nested byte-order bytes (buf[ofs+12..13])
 *   - the nested tag count (tcount at buf+ofs+14)
 *   - each entry's format word, components long and value-offset long
 * so that exif_format_get_size(format)*components can exceed 4, forcing the
 * dofs = d->offset + exif_get_long(buf+ofs+8) branch and the subsequent
 * memcpy(buf+dofs, dsize) which the single overflow-prone sanity check does
 * not cover.
 *
 * We do not clamp any of these controlling fields — libFuzzer gets the whole
 * range, and the recorded PoC (which uses the same dialect) remains a valid
 * seed because its leading "Exif\0\0"+TIFF+Apple layout is what we reproduce.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    // --- Route A: drive the raw fuzz bytes straight at the parser, exactly
    // as the reference harness maps them. This keeps the recorded PoC a valid
    // seed and reaches the anchored Apple-load site unchanged.
    {
        ExifData *image = exif_data_new_from_data(data,
                                                  (unsigned int)size);
        if (image) {
            // Touch the maker-note so the loaded Apple entries get read back
            // through the value-interpretation path too.
            ExifMnoteData *mn = exif_data_get_mnote_data(image);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num; ++i) {
                    char vbuf[256];
                    exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                }
            }
            exif_data_unref(image);
        }
    }

    // --- Route B: synthesise an Apple MakerNote container from the fuzz bytes,
    // forcing the dsize>4 memcpy branch. This is the NEW route: we build the
    // container in the harness so the fuzzer starts inside the Apple dialect
    // and can vary the per-entry format/components/offset fields freely.
    if (size >= 8) {
        // Carve controlling fields from the first bytes.
        unsigned order_byte     = data[0];            // chooses nested II vs MM
        unsigned tcount         = data[1];            // nested tag count (0..255)
        unsigned fmt_word       = ((unsigned)data[2] | ((unsigned)data[3] << 8));
        unsigned comp_long      = ((unsigned)data[4] | ((unsigned)data[5] << 8));
        unsigned valoff_long    = ((unsigned)data[6] | ((unsigned)data[7] << 8));

        const unsigned char apple_sig[12] = {
            'A','p','p','l','e',' ','i','O','S','\0','\0','\0'
        };
        // Nested header (2 bytes order) + 2 bytes version/pad + 2 bytes count
        // The Apple loader uses: ofs = d->offset + 6; reads buf[ofs+12..15].
        // d->offset here is the MakerNote tag's data offset inside the TIFF.
        //
        // The MakerNote value body layout we emit:
        //   [0..11]  "Apple iOS\0\0\0"
        //   [12..13] nested byte order ('II' or 'MM')
        //   [14..15] (part of what loader treats as ofs+12..13 after +6? )
        //
        // Note: in exif_mnote_data_apple_load, ofs = d->offset + 6, then it
        // reads buf[ofs+12], buf[ofs+13] for order and buf+ofs+14 for tcount.
        // d->offset is offset_mnote (the MakerNote data position within the
        // TIFF stream, which is what set_offset provides). We cannot precisely
        // predict offset_mnote, so we make the body large and fill the region
        // generously; the fuzzer mutates it to land the branch.

        // Build the MakerNote value: signature + a block the loader indexes.
        // Make the per-entry fields appear at a plausible position and let the
        // fuzzer's mutation + the real offset_mnote line things up.
        unsigned mnote_body_len = 12      // signature
                                + 2       // nested order
                                + 2       // pad/version
                                + 2       // tcount
                                + tcount * 12  // entries
                                + 64;          // slack for value data
        if (mnote_body_len > 60000) mnote_body_len = 60000; // keep it bounded

        unsigned char *mnote = (unsigned char *)malloc(mnote_body_len);
        if (mnote) {
            memset(mnote, 0, mnote_body_len);
            memcpy(mnote, apple_sig, 12);

            int intel = (order_byte & 1) == 0;
            unsigned p = 12;
            mnote[p]   = intel ? 'I' : 'M';
            mnote[p+1] = intel ? 'I' : 'M';
            p += 2;
            // version / pad
            mnote[p] = 0x00; mnote[p+1] = 0x01;
            p += 2;
            // nested tcount
            if (intel) put16le(mnote + p, tcount);
            else { mnote[p] = (unsigned char)((tcount >> 8) & 0xff);
                   mnote[p+1] = (unsigned char)(tcount & 0xff); }
            p += 2;

            // Emit entries: tag(2) format(2) components(4) valueoffset(4)
            for (unsigned i = 0; i < tcount && p + 12 <= mnote_body_len; ++i) {
                if (intel) {
                    put16le(mnote + p, 0x0001 + i);     // tag
                    put16le(mnote + p + 2, fmt_word);   // format (fuzzed)
                    put32le(mnote + p + 4, comp_long);  // components (fuzzed)
                    put32le(mnote + p + 8, valoff_long);// value offset (fuzzed)
                } else {
                    mnote[p]   = (unsigned char)(((0x0001 + i) >> 8) & 0xff);
                    mnote[p+1] = (unsigned char)((0x0001 + i) & 0xff);
                    mnote[p+2] = (unsigned char)((fmt_word >> 8) & 0xff);
                    mnote[p+3] = (unsigned char)(fmt_word & 0xff);
                    mnote[p+4] = (unsigned char)((comp_long >> 24) & 0xff);
                    mnote[p+5] = (unsigned char)((comp_long >> 16) & 0xff);
                    mnote[p+6] = (unsigned char)((comp_long >> 8) & 0xff);
                    mnote[p+7] = (unsigned char)(comp_long & 0xff);
                    mnote[p+8] = (unsigned char)((valoff_long >> 24) & 0xff);
                    mnote[p+9] = (unsigned char)((valoff_long >> 16) & 0xff);
                    mnote[p+10]= (unsigned char)((valoff_long >> 8) & 0xff);
                    mnote[p+11]= (unsigned char)(valoff_long & 0xff);
                }
                p += 12;
            }

            // Also fold any remaining fuzz payload into the value-data slack so
            // the memcpy source region varies with the input.
            if (size > 8) {
                unsigned avail = mnote_body_len - p;
                unsigned take = (unsigned)(size - 8);
                if (take > avail) take = avail;
                memcpy(mnote + p, data + 8, take);
            }

            // Now wrap this MakerNote value in a minimal EXIF/TIFF container.
            //   "Exif\0\0" (6)
            //   TIFF header: "II" 0x2a 0x00  IFD0-offset=8  (8 bytes)
            //   IFD0: count=1, one entry (MakerNote tag 0x927c),
            //         next-IFD=0.
            //   MakerNote entry: tag(2)=0x927c format(2)=7(UNDEFINED)
            //         components(4)=mnote_body_len valueoffset(4)=data area.
            //   Then the MakerNote body.
            const unsigned exif_hdr = 6;
            const unsigned tiff_hdr = 8;
            const unsigned ifd0_count = 2;              // number-of-entries field
            const unsigned ifd0_entry = 12;             // the single entry
            const unsigned ifd0_next  = 4;              // next-IFD pointer
            // MakerNote value must live past the IFD. Value offset is relative
            // to the TIFF header start (i.e. after the "Exif\0\0").
            unsigned ifd0_off = tiff_hdr;               // IFD0 begins at TIFF+8
            unsigned ifd0_size = ifd0_count + ifd0_entry + ifd0_next;
            unsigned mnote_val_off = ifd0_off + ifd0_size; // relative to TIFF
            unsigned total = exif_hdr + tiff_hdr + ifd0_size + mnote_body_len;

            unsigned char *blob = (unsigned char *)malloc(total);
            if (blob) {
                unsigned char *b = blob;
                // "Exif\0\0"
                b[0]='E'; b[1]='x'; b[2]='i'; b[3]='f'; b[4]=0; b[5]=0;
                unsigned char *tiff = b + exif_hdr;
                // TIFF header, Intel
                tiff[0]='I'; tiff[1]='I';
                put16le(tiff + 2, 0x002a);
                put32le(tiff + 4, ifd0_off);         // IFD0 at offset 8
                // IFD0
                unsigned char *ifd = tiff + ifd0_off;
                put16le(ifd, 1);                     // one directory entry
                unsigned char *ent = ifd + 2;
                put16le(ent, 0x927c);                // MakerNote tag
                put16le(ent + 2, 7);                 // format = UNDEFINED
                put32le(ent + 4, mnote_body_len);    // components = byte count
                put32le(ent + 8, mnote_val_off);     // value offset (TIFF rel.)
                // next IFD pointer = 0
                put32le(ifd + 2 + 12, 0);
                // MakerNote body
                memcpy(tiff + mnote_val_off, mnote, mnote_body_len);

                ExifData *img2 = exif_data_new_from_data(blob, total);
                if (img2) {
                    ExifMnoteData *mn = exif_data_get_mnote_data(img2);
                    if (mn) {
                        int num = exif_mnote_data_count(mn);

                        // --- Oracle: the number of parsed Apple entries must
                        // never exceed the count physically representable in
                        // the MakerNote body. If the loader trusted a tcount
                        // that the body cannot hold, a crash-suppressing fix
                        // that merely clamped the read would still leave this
                        // relation violated.
                        unsigned max_possible =
                            (mnote_body_len > 18)
                              ? ((mnote_body_len - 18) / 12 + 1)
                              : 1;
                        if (num > 0 &&
                            (unsigned)num > max_possible + 2) {
                            fprintf(stderr,
                                "[oracle:apple-count] parsed %d entries but "
                                "body (%u bytes) can hold at most ~%u\n",
                                num, mnote_body_len, max_possible);
                            std::abort();
                        }

                        for (int i = 0; i < num; ++i) {
                            char vbuf[256];
                            exif_mnote_data_get_value(mn, i, vbuf,
                                                      sizeof(vbuf));
                        }
                    }
                    exif_data_unref(img2);
                }
                free(blob);
            }
            free(mnote);
        }
    }

    return 0;
}