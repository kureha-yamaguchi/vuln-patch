#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * Sibling-bug probe for the exif_get_sshort / exif_mnote_data_apple_load
 * out-of-bounds READ.
 *
 * Root cause: exif_mnote_data_apple_load trusts tcount (a 16-bit count read
 * from the MakerNote) and later indexes buf + dofs / copies dsize bytes
 * without a full bounds check against buf_size.  The reported crash walks in
 * through exif_data_new_from_data -> exif_data_load_data -> interpret_maker_note.
 *
 * This harness deliberately AVOIDS re-walking that exact path first.  Instead
 * it drives the SAME input bytes through a DIFFERENT public entry point --
 * exif_loader_get_data() -- which feeds exif_data_load_data via a different
 * caller (streaming assembly of the buffer), so the stack leading to the fault
 * differs.  It also exercises the loader in a chunked/re-entrant fashion.
 *
 * In addition it adds a metamorphic oracle (no sanitizer performs it):
 * whole-buffer loading and byte-at-a-time streaming of the identical input
 * must produce the same MakerNote tag count.  A fix that, e.g., bounds-checks
 * one path but not the other, or that silently truncates differently, would
 * make these disagree -> [oracle:loader_stream_mismatch].
 */

static int mnote_count_via_loader_whole(const uint8_t *data, size_t size) {
    ExifLoader *loader = exif_loader_new();
    if (!loader) return -1;
    exif_loader_write(loader, const_cast<unsigned char *>(data),
                      (unsigned int)size);
    ExifData *ed = exif_loader_get_data(loader);
    int count = -1;
    if (ed) {
        ExifMnoteData *mn = exif_data_get_mnote_data(ed);
        if (mn) {
            count = exif_mnote_data_count(mn);
            /* Exercise value extraction for each tag -- this walks the
             * entry->data buffers populated by the (unchecked) memcpy. */
            for (int i = 0; i < count; ++i) {
                char buf[256];
                exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
            }
        }
        exif_data_unref(ed);
    }
    exif_loader_unref(loader);
    return count;
}

static int mnote_count_via_loader_chunked(const uint8_t *data, size_t size,
                                          size_t chunk) {
    ExifLoader *loader = exif_loader_new();
    if (!loader) return -1;
    if (chunk == 0) chunk = 1;
    for (size_t off = 0; off < size; off += chunk) {
        size_t n = chunk;
        if (off + n > size) n = size - off;
        /* exif_loader_write returns 0 when it no longer wants data. */
        if (!exif_loader_write(loader,
                               const_cast<unsigned char *>(data + off),
                               (unsigned int)n))
            break;
    }
    ExifData *ed = exif_loader_get_data(loader);
    int count = -1;
    if (ed) {
        ExifMnoteData *mn = exif_data_get_mnote_data(ed);
        if (mn) {
            count = exif_mnote_data_count(mn);
            for (int i = 0; i < count; ++i) {
                char buf[256];
                exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
            }
        }
        exif_data_unref(ed);
    }
    exif_loader_unref(loader);
    return count;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Primary path (sibling entry point): whole-buffer loader. This routes the
     * PoC bytes into exif_data_load_data via exif_loader_get_data rather than
     * exif_data_new_from_data, changing the stack to the vulnerable
     * exif_mnote_data_apple_load. */
    int count_whole = mnote_count_via_loader_whole(data, size);

    /* Secondary path: feed the identical bytes to the loader in small chunks.
     * This hammers the streaming buffer-growth logic that ultimately hands the
     * same assembled buffer to exif_data_load_data. Vary the chunk size by the
     * first byte so mutations explore different fragmentations. */
    size_t chunk = (size_t)(data[0] ? data[0] : 1);
    int count_chunked = mnote_count_via_loader_chunked(data, size, chunk);

    /* Metamorphic oracle: the loader must assemble the same logical EXIF blob
     * regardless of how the input was fragmented across write() calls. If both
     * paths produced a MakerNote, their tag counts must agree. A divergence
     * means one assembly path mis-sized / truncated the buffer relative to the
     * other -- exactly the class of inconsistency that lets an unchecked
     * tcount read past one buffer but not the other. */
    if (count_whole >= 0 && count_chunked >= 0 &&
        count_whole != count_chunked) {
        fprintf(stderr,
                "[oracle:loader_stream_mismatch] whole=%d chunked=%d "
                "(chunk=%zu size=%zu)\n",
                count_whole, count_chunked, chunk, size);
        std::abort();
    }

    return 0;
}