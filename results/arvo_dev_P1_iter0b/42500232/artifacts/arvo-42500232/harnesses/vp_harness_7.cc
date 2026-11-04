#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * Sibling-bug harness for the exif_get_sshort / exif_mnote_data_apple_load
 * out-of-bounds read.
 *
 * ROOT CAUSE (from the crash report):
 *   exif_mnote_data_apple_load() computes tcount from exif_get_short() on
 *   bytes it only loosely range-checks, then reads tag/format/components
 *   at buf+ofs (and memcpy's from buf+dofs) WITHOUT revalidating that
 *   ofs/dofs/dsize stay inside buf_size. The only "sanity check" is
 *       buf_size < 6 + 16 + tcount*6 + 4
 *   which (a) can overflow tcount*6, and (b) accounts for 6 bytes/tag while
 *   the loop actually advances 12 bytes/tag and dereferences up to ofs+12 /
 *   dofs+dsize. exif_get_sshort then reads past the heap buffer.
 *
 * The reported crash was found driving the PoC through exif_data_new_from_data.
 * This harness instead routes the SAME input shape through a DIFFERENT public
 * entry point into exif_data_load_data -> interpret_maker_note -> ...apple_load:
 *
 *     exif_loader_get_data()  [libexif/exif-loader.c:424]
 *
 * which is a distinct, un-fuzzed caller of exif_data_load_data(). That changes
 * the stack above the fault (exif_loader_get_data instead of
 * exif_data_new_from_data), and additionally exercises the loader's own
 * chunked-write path that assembles the buffer differently.
 *
 * On top of that we add a metamorphic oracle (no sanitizer performs it):
 * feeding identical bytes through the two independent public entry points
 * (exif_loader_get_data vs exif_data_new_from_data) must agree on whether
 * a MakerNote was recognised and on how many MakerNote entries it produced.
 * A fix that only hardens one path, or that leaves count/offset bookkeeping
 * inconsistent between the two, trips [oracle:mnote-path-divergence].
 */

static int mnote_count_from(ExifData *ed) {
    if (!ed) return -1;
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (!mn) return -2;
    int num = exif_mnote_data_count(mn);
    /* Walk every entry's value extraction too, exercising the per-entry
       get_value routines (mnote_canon/fuji/apple entry get_value). */
    for (int i = 0; i < num; ++i) {
        char buf[1024];
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    }
    return num;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* ---- Path A: feed the raw bytes through the ExifLoader streaming API.
       We split the input into chunks so the loader's incremental buffer
       assembly (exif_loader_write / exif_loader_get_data) is exercised,
       then reach exif_data_load_data from a caller the original crash's
       stack never passed through. ---- */
    int countA = -3;
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            /* Derive a chunk size from the first byte so mutations vary the
               fragmentation of the writes without re-encoding the payload. */
            size_t chunk = (size_t)(data[0]) + 1;
            if (chunk == 0) chunk = 1;
            size_t off = 0;
            while (off < size) {
                size_t n = size - off;
                if (n > chunk) n = chunk;
                /* exif_loader_write copies the bytes verbatim; no re-encoding. */
                if (exif_loader_write(loader, (unsigned char *)(data + off),
                                      (unsigned int)n) == 0)
                    break;
                off += n;
            }
            ExifData *edA = exif_loader_get_data(loader);
            if (edA) {
                countA = mnote_count_from(edA);
                /* Exercise the rest of the manipulation surface. */
                unsigned char *sbuf = nullptr;
                unsigned int ssz = 0;
                exif_data_save_data(edA, &sbuf, &ssz);
                free(sbuf);
                exif_data_fix(edA);
                exif_data_unref(edA);
            }
            exif_loader_unref(loader);
        }
    }

    /* ---- Path B: the original public entry, same bytes, no re-encoding.
       Keeping the PoC's bytes-to-API mapping so the seeded PoC stays valid. ---- */
    int countB = -4;
    {
        ExifData *edB = exif_data_new_from_data(data, (unsigned int)size);
        if (edB) {
            countB = mnote_count_from(edB);
            unsigned char *sbuf = nullptr;
            unsigned int ssz = 0;
            exif_data_save_data(edB, &sbuf, &ssz);
            free(sbuf);
            exif_data_fix(edB);
            exif_data_unref(edB);
        }
    }

    /* ---- Metamorphic oracle ----
       Only compare when BOTH entry points successfully parsed an EXIF
       structure that reached the MakerNote stage (count >= 0). The loader
       and the one-shot parser feed exactly the same conformant EXIF bytes
       into the same exif_data_load_data; any correct implementation must
       therefore agree on the number of recognised MakerNote entries.
       Divergence means one path's bookkeeping / bounds handling differs
       from the other's for identical input — exactly the kind of gap a
       partial fix to the apple_load overflow would leave behind. */
    if (countA >= 0 && countB >= 0 && countA != countB) {
        fprintf(stderr,
                "[oracle:mnote-path-divergence] loader=%d new_from_data=%d "
                "for identical input of %zu bytes\n",
                countA, countB, size);
        std::abort();
    }

    return 0;
}