#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

// Drive mnote value extraction after a load (same deep region as the PoC,
// but reached via multiple entry points / modes).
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    // --- NEW ROUTE FIRST: the streaming loader entry point ---
    // exif_loader_write() feeds attacker bytes through the loader state
    // machine, then exif_loader_get_data() runs exif_data_load_data() ->
    // interpret_maker_note() -> exif_mnote_data_apple_load() on the SAME
    // bytes, but from a public entry point no accepted harness drives into
    // the maker-note region. Do this real work before the anchored call so
    // that on the fixed build the whole harness runs and the fuzzer explores
    // this route further.
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            // Feed the whole buffer in two chunks to exercise the loader's
            // internal reassembly/offset handling (different code path than
            // a single monolithic write).
            size_t half = size / 2;
            if (half > 0) {
                exif_loader_write(loader, const_cast<unsigned char *>(data), (unsigned int)half);
            }
            if (size - half > 0) {
                exif_loader_write(loader,
                                  const_cast<unsigned char *>(data + half),
                                  (unsigned int)(size - half));
            }
            ExifData *ld = exif_loader_get_data(loader);
            if (ld) {
                // Drive the loaded maker-note data through the stringifier,
                // reaching the per-entry over-read site (H1) on the data copy.
                mnote_dump(ld);
                exif_data_unref(ld);
            }
            exif_loader_unref(loader);
        }
    }

    // --- ANCHOR: exact reference byte-to-API mapping for the PoC ---
    // Pass (data, size) straight through, no prefix consumed, no re-encoding.
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
        // Exercise maker-note parsing region as the reference harness does,
        // but also add a metamorphic re-load oracle below.
        exif_data_get_mnote_data(image);
        mnote_dump(image);

        // --- METAMORPHIC ORACLE: idempotence of save/reload ---
        // Any correct implementation must produce a byte stream that, when
        // re-parsed, yields the same maker-note entry count. A fix that
        // merely clamps the over-read must still keep this invariant; a fix
        // that silently truncates differently is caught here.
        unsigned char *buf = nullptr;
        unsigned int sz = 0;
        exif_data_save_data(image, &buf, &sz);
        if (buf && sz) {
            ExifData *re = exif_data_new_from_data(buf, sz);
            if (re) {
                ExifMnoteData *mn1 = exif_data_get_mnote_data(image);
                ExifMnoteData *mn2 = exif_data_get_mnote_data(re);
                int c1 = mn1 ? exif_mnote_data_count(mn1) : 0;
                int c2 = mn2 ? exif_mnote_data_count(mn2) : 0;

                // Re-saving the re-parsed data must be idempotent in count.
                unsigned char *buf2 = nullptr;
                unsigned int sz2 = 0;
                exif_data_save_data(re, &buf2, &sz2);
                if (buf2 && sz2) {
                    ExifData *re2 = exif_data_new_from_data(buf2, sz2);
                    if (re2) {
                        ExifMnoteData *mn3 = exif_data_get_mnote_data(re2);
                        int c3 = mn3 ? exif_mnote_data_count(mn3) : 0;
                        // Second round-trip must equal the first round-trip.
                        if (c2 != c3) {
                            fprintf(stderr,
                                "[oracle:mnote-roundtrip] maker-note count not "
                                "idempotent across save/reload: c2=%d c3=%d\n",
                                c2, c3);
                            std::abort();
                        }
                        exif_data_unref(re2);
                    }
                    free(buf2);
                }
                (void)c1;
                exif_data_unref(re);
            }
            free(buf);
        }

        exif_data_fix(image);
        exif_data_unref(image);
    }

    return 0;
}