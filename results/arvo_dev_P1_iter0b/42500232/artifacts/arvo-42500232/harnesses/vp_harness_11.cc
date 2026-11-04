#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>

/*
 * Root cause under analysis (OSS-Fuzz libexif, heap-buffer-overflow in
 * exif_get_sshort via exif_mnote_data_apple_load):
 *
 *   exif_mnote_data_apple_load() reads a 16-bit tag count `tcount` from the
 *   MakerNote, performs a bounds check
 *       buf_size < 6 + 16 + tcount*6 + 4
 *   and then iterates tcount times reading 12 bytes per entry starting at
 *   ofs (= d->offset + 6 + 16). The sanity check uses tcount*6 but the loop
 *   consumes 12 bytes per entry plus arbitrary data-offset reads (dofs from
 *   exif_get_long), so entries near the end read past the buffer — the
 *   innermost over-read lands in exif_get_sshort / exif_get_short /
 *   exif_get_long reading the per-entry fields.
 *
 * This harness keeps the reference harness's exact bytes-to-API mapping
 * (exif_data_new_from_data(data, size)) so the recorded PoC remains a valid
 * seed, then drives the parsed ExifData deeper than the reference harness and
 * adds a metamorphic oracle:
 *
 *   The MakerNote parse path is deterministic: parsing the SAME input bytes
 *   twice must yield the SAME MakerNote entry count. Any correct
 *   implementation is a pure function of its input here (no global mutable
 *   state affects the count). A disagreement means the parse depends on
 *   uninitialised / out-of-bounds memory — exactly the symptom of the
 *   over-read root cause — and is reported via [oracle:*].
 *
 * We also exercise the per-entry value formatting path (mnote entry get_value)
 * which re-reads the same under-validated entry buffers through
 * exif_get_short / exif_get_sshort along a different call chain
 * (mnote_*_entry_get_value), probing for sibling over-reads the apple-load
 * length check never guarded.
 */

static int mnote_count_for(const uint8_t *data, size_t size) {
    ExifData *ed = exif_data_new_from_data(data, (unsigned int)size);
    if (!ed)
        return -1;

    int count = -1;
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (mn) {
        count = exif_mnote_data_count(mn);
        /* Drive the per-entry value extraction: this re-parses the same
         * under-validated entry buffers through exif_get_short/get_sshort via
         * the mnote_*_entry_get_value route-in functions. */
        for (int i = 0; i < count; ++i) {
            char buf[1024];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
            const char *nm = exif_mnote_data_get_name(mn, i);
            const char *tt = exif_mnote_data_get_title(mn, i);
            (void)nm;
            (void)tt;
        }
    }

    exif_data_unref(ed);
    return count;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Anchor: same bytes-to-API mapping as the reference harness. */
    int c1 = mnote_count_for(data, size);

    /* Metamorphic / determinism oracle: a correct parser is a pure function
     * of the input bytes. Parse the identical bytes a second time and compare
     * the derived MakerNote entry count. A mismatch implies the count was
     * computed from memory outside the input buffer (the over-read root
     * cause) rather than from the input itself. */
    int c2 = mnote_count_for(data, size);

    if (c1 != c2) {
        fprintf(stderr,
                "[oracle:mnote-count-nondeterministic] "
                "parse1=%d parse2=%d for identical %zu-byte input\n",
                c1, c2, size);
        std::abort();
    }

    return 0;
}