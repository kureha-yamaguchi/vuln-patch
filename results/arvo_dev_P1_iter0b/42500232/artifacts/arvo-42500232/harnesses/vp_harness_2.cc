#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-utils.h>

// Sibling-bug probe for the Apple MakerNote heap-buffer-overflow root cause.
//
// ROOT CAUSE (from the crash report): exif_mnote_data_apple_load() derives
// tcount from the MakerNote body with exif_get_short(), then its "sanity check"
//     if (buf_size < 6 + 16 + tcount * 6 + 4) ...
// can overflow (tcount is attacker-controlled up to 0xffff, 'tcount * 6'
// stays well within unsigned int so that is not the overflow here), but more
// importantly the per-entry loop reads exif_get_short/exif_get_long at
// buf+ofs (+2,+4,+8) and memcpy's from buf+dofs with a size (dsize) and an
// offset (dofs = d->offset + exif_get_long(...)) that are never bounds-checked
// against buf_size. Any of exif_get_sshort/exif_get_short/exif_get_long thus
// read past the end of the MakerNote buffer -> the reported crash in
// exif_get_sshort.
//
// This harness keeps the reference target's exact bytes->API mapping
// (exif_data_new_from_data(data, size)) so the recorded PoC stays a valid seed,
// then EXPLORES:
//   * walks the MakerNote tags via the public mnote accessors (another route
//     that re-reads the same under-sized entries);
//   * re-parses the SAME bytes through the ExifLoader path (exif_loader_get_data),
//     a sibling entry point into exif_data_load_data -> interpret_maker_note ->
//     exif_mnote_data_apple_load that no existing target exercises;
//   * a metamorphic oracle: feeding identical bytes through the two public
//     entry points (exif_data_new_from_data vs ExifLoader) must agree on the
//     MakerNote tag count. A correct implementation parses the same buffer the
//     same way; a disagreement means one path's bounds handling diverged.

static ExifData *parse_via_new_from_data(const uint8_t *data, size_t size) {
    return exif_data_new_from_data(data, static_cast<unsigned int>(size));
}

static ExifData *parse_via_loader(const uint8_t *data, size_t size) {
    ExifLoader *loader = exif_loader_new();
    if (!loader) return nullptr;
    exif_loader_write(loader, const_cast<unsigned char *>(data),
                      static_cast<unsigned int>(size));
    ExifData *ed = exif_loader_get_data(loader);
    exif_loader_unref(loader);
    return ed;
}

// Drive deep into the MakerNote region: re-read every tag's value, which forces
// the library back through the same per-entry data it loaded (and may re-touch
// the out-of-bounds entries created by the vulnerable loader).
static int walk_mnote(ExifData *data) {
    if (!data) return -1;
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (!mn) return -1;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
        char buf[1024];
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        (void)exif_mnote_data_get_name(mn, i);
        (void)exif_mnote_data_get_title(mn, i);
        (void)exif_mnote_data_get_description(mn, i);
    }
    return num;
}

static void dump_value(ExifEntry *entry, void *) {
    char buf[1024];
    exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *) {
    exif_content_foreach_entry(content, dump_value, nullptr);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    // --- Anchor: exact reference mapping, keeps the PoC a valid seed. ---
    ExifData *image = parse_via_new_from_data(data, size);

    int count_a = -1;
    if (image) {
        exif_data_foreach_content(image, data_func, nullptr);
        count_a = walk_mnote(image);

        // Exercise additional post-parse code over the same structures.
        unsigned char *outbuf = nullptr;
        unsigned int outsz = 0;
        exif_data_save_data(image, &outbuf, &outsz);
        free(outbuf);
        exif_data_fix(image);
        exif_data_unref(image);
    }

    // --- Explore: sibling entry point into the same parse/mnote path. ---
    ExifData *image2 = parse_via_loader(data, size);
    int count_b = -1;
    if (image2) {
        count_b = walk_mnote(image2);
    }

    // --- Metamorphic oracle ---------------------------------------------
    // The two public entry points parse the exact same byte buffer. A correct
    // implementation must derive the same MakerNote tag count regardless of
    // which entry point was used. A divergence here means one of the paths
    // handled the (attacker-controlled, potentially out-of-bounds) tag count /
    // bounds check differently from the other -> a sibling of the apple_load
    // bounds-handling bug that no sanitizer would flag because neither path
    // necessarily crashed.
    if (count_a >= 0 && count_b >= 0 && count_a != count_b) {
        fprintf(stderr,
                "[oracle:mnote_count_divergence] new_from_data=%d loader=%d\n",
                count_a, count_b);
        std::abort();
    }

    if (image2) {
        exif_data_unref(image2);
    }

    return 0;
}