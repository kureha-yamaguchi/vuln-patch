#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>
#include <libexif/exif-mnote-data.h>

/*
 * Root cause under analysis (crash report):
 *   exif_mnote_data_apple_load() reads MakerNote entries with exif_get_short /
 *   exif_get_long and memcpy()s each entry's data out of `buf` without ever
 *   bounding `dofs`/`dsize` against `buf_size`. The only sanity check is on the
 *   *count* of tags (tcount*6+...), not on where each tag's payload actually
 *   lives. exif_get_sshort/exif_get_short themselves never validate that the
 *   2 bytes they dereference are in range — the caller is simply assumed to
 *   have bounded the pointer. The PoC violates that assumption, so a read of
 *   size 1 runs off the heap allocation that backs the MakerNote blob.
 *
 * The bytes-to-API mapping is kept identical to the reference harness
 * (exif_data_new_from_data(data, size)) so the recorded PoC remains a valid
 * seed and lands in interpret_maker_note -> exif_mnote_data_apple_load.
 *
 * EXPLORE: we then drive the parsed MakerNote through additional public call
 * paths the reference harness exercises more weakly, and we add an oracle that
 * checks an invariant no sanitizer checks: every MakerNote entry the library
 * exposes via exif_mnote_data_count() must be individually retrievable by
 * exif_mnote_data_get_value() for every index in [0, count). A count that
 * reports entries the accessor cannot honour signals the same unchecked-bounds
 * confusion that produced the overflow.
 */

static void dump_entry(ExifEntry *entry, void *user_data) {
    (void)user_data;
    char buf[1024];
    exif_entry_get_value(entry, buf, sizeof(buf));
}

static void dump_content(ExifContent *content, void *user_data) {
    (void)user_data;
    exif_content_foreach_entry(content, dump_entry, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Same byte mapping as the reference harness: feed (data,size) directly. */
    ExifData *ed = exif_data_new_from_data(data, size);
    if (!ed)
        return 0;

    /* Walk all standard IFD content (exercises exif_get_short on tag paths). */
    exif_data_foreach_content(ed, dump_content, NULL);

    /*
     * Drive the MakerNote region the crash lives in. exif_data_get_mnote_data()
     * returns the ExifMnoteData built inside interpret_maker_note() ->
     * exif_mnote_data_load() -> exif_mnote_data_apple_load() (for the Apple
     * variant seeded by the PoC), or the Canon/Fuji/etc. variant for mutated
     * inputs. Enumerating each entry forces the entry accessors to walk the
     * same (possibly out-of-range) data the loader stashed.
     */
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (mn) {
        int count = exif_mnote_data_count(mn);

        /* ORACLE: a non-negative, finite count is expected. A wildly large or
         * negative count means the loader trusted an attacker-controlled tag
         * count without reconciling it against the data actually present. */
        if (count < 0) {
            fprintf(stderr,
                    "[oracle:mnote-count-negative] exif_mnote_data_count "
                    "returned %d\n", count);
            std::abort();
        }

        for (int i = 0; i < count; ++i) {
            char vbuf[1024];
            /* Clear so we can detect the "no value produced" case. */
            vbuf[0] = '\0';

            const char *name = exif_mnote_data_get_name(mn, i);
            const char *title = exif_mnote_data_get_title(mn, i);
            const char *desc = exif_mnote_data_get_description(mn, i);
            (void)name;
            (void)title;
            (void)desc;

            const char *val = exif_mnote_data_get_value(mn, i, vbuf,
                                                        sizeof(vbuf));

            /*
             * ORACLE: every index strictly below the reported count is, by
             * contract, a valid entry. get_value() returning NULL for an index
             * the count claims exists reveals that count and the entry array
             * disagree — the same book-keeping confusion behind the overflow.
             * (We only assert this for in-range indices, never guessing beyond
             * what the library itself reported.)
             */
            if (val == NULL) {
                fprintf(stderr,
                        "[oracle:mnote-value-missing] index %d of %d has no "
                        "value though count claims it exists\n", i, count);
                std::abort();
            }
        }

        /* Re-run the loop a second time: idempotence of read-only accessors.
         * A correct implementation yields the same count on repeated reads of
         * an unmodified object. */
        int count2 = exif_mnote_data_count(mn);
        if (count2 != count) {
            fprintf(stderr,
                    "[oracle:mnote-count-unstable] count changed %d -> %d on "
                    "repeated read of unmodified MakerNote\n", count, count2);
            std::abort();
        }
    }

    /* Round-trip through save/fix, same as the reference harness, to keep the
     * downstream serialiser exercised against the possibly-corrupt state. */
    unsigned char *out = NULL;
    unsigned int out_sz = 0;
    exif_data_save_data(ed, &out, &out_sz);
    if (out)
        free(out);

    exif_data_fix(ed);

    exif_data_unref(ed);
    return 0;
}