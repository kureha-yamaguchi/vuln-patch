#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>

/*
 * H2: Apple MakerNote with MOTOROLA ('MM') inner byte order.
 *
 * Route: exif_data_new_from_data -> exif_data_load_data -> interpret_maker_note
 *        -> exif_mnote_data_load -> exif_mnote_data_apple_load -> exif_get_short
 *        -> exif_get_sshort, hitting the EXIF_BYTE_ORDER_MOTOROLA switch arm.
 *
 * The reference harness passes (data,size) straight to exif_data_new_from_data;
 * we preserve that mapping for the primary parse so the recorded PoC still
 * drives the anchored call.  For exploration we build a SECOND copy of the
 * buffer with the MakerNote inner byte-order field forced to 'MM', so the
 * fuzzer starts inside the Motorola dialect of the Apple loader.
 *
 * New project function called that no accepted harness calls: exif_data_dump.
 *
 * Metamorphic oracle (no sanitizer checks this): for any in-bounds 2-byte
 * buffer, swapping the two bytes must turn an INTEL read into the MOTOROLA
 * read of the original, i.e. exif_get_short(b, INTEL) == exif_get_short(swapped, MOTOROLA).
 */

static void do_dump(ExifData *image) {
    if (!image) return;
    /* exif_data_dump prints to stdout; still exercises the content/entry walk
       and the maker-note value formatting on the parsed state. */
    exif_data_dump(image);

    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char buf[256];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Metamorphic oracle on the pure helpers, using a guaranteed in-bounds
       2-byte buffer carved from the fuzz input.  This validates the byte-order
       semantics of exif_get_short/exif_get_sshort independently of any
       out-of-bounds trigger. */
    if (size >= 2) {
        unsigned char b[2]  = { data[0], data[1] };
        unsigned char sw[2] = { data[1], data[0] };
        ExifShort le = exif_get_short(b,  EXIF_BYTE_ORDER_INTEL);
        ExifShort be = exif_get_short(sw, EXIF_BYTE_ORDER_MOTOROLA);
        if (le != be) {
            fprintf(stderr,
                    "[oracle:byteorder] exif_get_short INTEL(%02x%02x)=%u != "
                    "MOTOROLA(%02x%02x)=%u\n",
                    b[0], b[1], (unsigned)le, sw[0], sw[1], (unsigned)be);
            std::abort();
        }
    }

    /* Primary parse: feed (data,size) exactly like the reference harness so the
       recorded PoC still reaches the anchored call. */
    {
        ExifData *image = exif_data_new_from_data(data, size);
        if (image) {
            exif_data_get_mnote_data(image);
            do_dump(image);
            exif_data_unref(image);
        }
    }

    /* Exploration pass: build a mutated copy where, if an Apple-iOS MakerNote
       body is present, the inner byte-order marker is forced to 'MM' so that
       the MOTOROLA arm of exif_get_sshort is exercised inside
       exif_mnote_data_apple_load.  We locate the "Apple iOS\0" signature and
       set the two bytes that the loader reads as the inner byte order
       (buf[ofs+12], buf[ofs+13] where ofs = d->offset + 6).  Rather than
       recompute d->offset, we flip every 'II'/'I' pair that follows an
       "Apple iOS" tag marker to 'MM' heuristically, letting the fuzzer's
       mutations settle the exact placement.  The outer container's byte order
       and offsets are left to the fuzzer / PoC. */
    if (size >= 16 && size < (1u << 20)) {
        unsigned char *copy = (unsigned char *)malloc(size);
        if (copy) {
            memcpy(copy, data, size);

            /* Find the Apple MakerNote signature and force the FIRST inner
               byte-order field after it to 'MM'.  The signature as seen in the
               PoC body is "Apple iOS\0\0\0". */
            static const char sig[] = "Apple iOS";
            const size_t siglen = sizeof(sig) - 1;
            for (size_t i = 0; i + siglen + 16 <= size; ++i) {
                if (memcmp(copy + i, sig, siglen) == 0) {
                    /* After "Apple iOS\0\0\0" (12 bytes) comes the 2-byte inner
                       byte-order marker.  Force it to MOTOROLA. */
                    size_t bo = i + 12;
                    if (bo + 1 < size) {
                        copy[bo]     = 'M';
                        copy[bo + 1] = 'M';
                    }
                    break;
                }
            }

            ExifData *image2 = exif_data_new_from_data(copy, (unsigned int)size);
            if (image2) {
                exif_data_get_mnote_data(image2);
                do_dump(image2);
                exif_data_unref(image2);
            }
            free(copy);
        }
    }

    return 0;
}