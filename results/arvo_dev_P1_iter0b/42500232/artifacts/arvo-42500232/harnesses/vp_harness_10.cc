#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * Sibling-bug harness for the exif_get_sshort / exif_mnote_data_apple_load
 * heap-buffer-overflow root cause.
 *
 * ROOT CAUSE (from the crash report):
 *   exif_mnote_data_apple_load() computes tcount from
 *       tcount = exif_get_short(buf + ofs + 14, order)
 *   and sanity-checks buf_size against (6 + 16 + tcount*6 + 4), then reads
 *   per-entry tag/format/components/offset at buf+ofs via exif_get_short /
 *   exif_get_long WITHOUT re-validating that the entry data (and the
 *   dofs-based memcpy source) stay inside buf. A truncated / lying MakerNote
 *   therefore reads past the buffer in exif_get_sshort.
 *
 * The already-covered path reaches this through
 *   exif_data_new_from_data() -> exif_data_load_data() -> interpret_maker_note.
 *
 * This harness deliberately diverges in TWO ways so it does not merely
 * re-find the recorded crash:
 *
 *   (1) It routes the SAME input shape through a DIFFERENT public entry
 *       point: exif_loader (exif_loader_write / exif_loader_get_data),
 *       which is a distinct caller of exif_data_load_data and feeds the
 *       loader-reassembled buffer into the same apple-load path. The stack
 *       to any fault differs (exif_loader_get_data frame instead of
 *       exif_data_new_from_data).
 *
 *   (2) It adds a metamorphic / cross-entry oracle: the MakerNote tag count
 *       and tag values obtained from the data-path parse must agree with
 *       those obtained from the loader-path parse of the identical bytes.
 *       Two correct parses of the same bytes must produce the same number of
 *       MakerNote entries and the same formatted values. A fix that silently
 *       truncates one path but not the other (or that reads different,
 *       uninitialised memory on one path) would make these disagree even if
 *       no sanitizer fires.
 */

static ExifData *parse_via_data(const uint8_t *data, size_t size) {
    return exif_data_new_from_data(data, static_cast<unsigned int>(size));
}

static ExifData *parse_via_loader(const uint8_t *data, size_t size) {
    ExifLoader *loader = exif_loader_new();
    if (!loader)
        return nullptr;
    /* Feed bytes in two chunks to exercise loader reassembly. */
    size_t half = size / 2;
    if (half > 0)
        exif_loader_write(loader, const_cast<unsigned char *>(data),
                          static_cast<unsigned int>(half));
    if (size - half > 0)
        exif_loader_write(loader,
                          const_cast<unsigned char *>(data + half),
                          static_cast<unsigned int>(size - half));
    ExifData *ed = exif_loader_get_data(loader);
    exif_loader_unref(loader);
    return ed;
}

/* Count MakerNote entries and accumulate a cheap digest of their values. */
static int mnote_digest(ExifData *ed, unsigned long *digest_out) {
    unsigned long digest = 0;
    int num = 0;
    if (ed) {
        ExifMnoteData *mn = exif_data_get_mnote_data(ed);
        if (mn) {
            num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char buf[1024];
                buf[0] = '\0';
                const char *v = exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
                if (v) {
                    for (size_t k = 0; v[k] && k < sizeof(buf); ++k)
                        digest = digest * 131 + (unsigned char)v[k];
                }
                /* fold in id/name too */
                unsigned int id = exif_mnote_data_get_id(mn, i);
                digest = digest * 1000003u + id;
            }
        }
    }
    *digest_out = digest;
    return num;
}

/* Generic walk to exercise the rest of the touched region (entry formatting,
   byte-order conversions reached through exif_entry_get_value). */
static void dump_value(ExifEntry *entry, void * /*user_data*/) {
    char buf[1024];
    exif_entry_get_value(entry, buf, sizeof(buf));
}
static void data_func(ExifContent *content, void * /*user_data*/) {
    exif_content_foreach_entry(content, dump_value, nullptr);
}
static void data_dump(ExifData *data) {
    exif_data_foreach_content(data, data_func, nullptr);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    /* Keep the PoC bytes-to-API mapping intact: pass (data,size) unmodified. */

    /* --- Path A: public data entry point (same as reference harness). --- */
    ExifData *ed_data = parse_via_data(data, size);

    unsigned long digest_data = 0;
    int num_data = -1;
    if (ed_data) {
        data_dump(ed_data);
        num_data = mnote_digest(ed_data, &digest_data);
    }

    /* --- Path B: loader entry point (distinct caller of the same region). --- */
    ExifData *ed_loader = parse_via_loader(data, size);

    unsigned long digest_loader = 0;
    int num_loader = -1;
    if (ed_loader) {
        data_dump(ed_loader);
        num_loader = mnote_digest(ed_loader, &digest_loader);
    }

    /*
     * Cross-entry oracle.
     *
     * The exif loader, when handed a raw EXIF blob, strips any JPEG/APP1
     * framing but ultimately calls exif_data_load_data on the same tag
     * payload. For a blob that *is* already a bare "Exif\0\0" + TIFF stream
     * (which is exactly the recorded PoC shape), both entry points parse the
     * identical MakerNote bytes. A correct library must therefore report the
     * same MakerNote entry count and the same per-entry value digest on both
     * paths. If one path silently truncates or reads different memory, the
     * counts/digests diverge even when no sanitizer fires.
     *
     * Only assert when both paths actually produced an ExifData AND both saw
     * a MakerNote (num >= 0 means we reached the mnote query). We guard
     * against the legitimate case where only one framing is recognised: that
     * is not a bug, so require both to have a MakerNote present.
     */
    if (ed_data && ed_loader && num_data > 0 && num_loader > 0) {
        if (num_data != num_loader) {
            fprintf(stderr,
                    "[oracle:mnote-count-mismatch] data-path=%d loader-path=%d "
                    "for identical EXIF payload\n",
                    num_data, num_loader);
            std::abort();
        }
        if (digest_data != digest_loader) {
            fprintf(stderr,
                    "[oracle:mnote-value-mismatch] data-path=0x%lx "
                    "loader-path=0x%lx for identical EXIF payload "
                    "(count=%d)\n",
                    digest_data, digest_loader, num_data);
            std::abort();
        }
    }

    if (ed_data) {
        unsigned char *outbuf = nullptr;
        unsigned int outsz = 0;
        exif_data_save_data(ed_data, &outbuf, &outsz);
        free(outbuf);
        exif_data_fix(ed_data);
        exif_data_unref(ed_data);
    }
    if (ed_loader) {
        exif_data_unref(ed_loader);
    }

    return 0;
}