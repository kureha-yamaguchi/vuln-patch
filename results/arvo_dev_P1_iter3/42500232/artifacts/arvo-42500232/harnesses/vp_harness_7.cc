#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Walk every MakerNote entry, forcing value extraction so the Apple loader's
   per-entry data (the memcpy'd dofs/dsize region from H1) is actually read. */
static int dump_mnote(ExifData *data) {
    int num = 0;
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (mn) {
        num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char buf[1024];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
            exif_mnote_data_get_name(mn, i);
            exif_mnote_data_get_title(mn, i);
            exif_mnote_data_get_description(mn, i);
        }
    }
    return num;
}

static void dump_entry(ExifEntry *entry, void *user_data) {
    (void)user_data;
    char buf[256];
    exif_entry_get_value(entry, buf, sizeof(buf));
}

static void dump_content(ExifContent *content, void *user_data) {
    (void)user_data;
    exif_content_foreach_entry(content, dump_entry, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    /* --- Route A (NEW): the incremental loader public entry.
       Feed the same raw bytes through exif_loader_new/write/get_data, which
       funnels into exif_data_load_data -> interpret_maker_note ->
       exif_mnote_data_apple_load exactly like the direct path, but via the
       chunked loader that no accepted Apple-loader harness exercises.
       We carve the first byte as a chunk-size selector so libFuzzer can
       vary how the MakerNote blob is fragmented across writes --- this
       stresses whether the loose tcount*6 / unbounded dofs assumption is
       sensitive to buffering, since the final assembled buffer is what the
       Apple loader indexes with buf+dofs. */
    unsigned int chunk = (unsigned int)data[0];
    if (chunk == 0)
        chunk = size;              /* single write */
    else
        chunk = (chunk % size) + 1;

    long loader_count = -1;
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        size_t off = 0;
        while (off < size) {
            size_t n = chunk;
            if (n > size - off)
                n = size - off;
            exif_loader_write(loader, const_cast<unsigned char *>(data + off),
                              (unsigned int)n);
            off += n;
        }
        ExifData *ld = exif_loader_get_data(loader);
        if (ld) {
            /* Drive the maker-note extraction path: this is where the
               H1 per-entry memcpy'd data (buf+dofs .. dofs+dsize) gets
               touched during value formatting. */
            loader_count = dump_mnote(ld);
            exif_data_foreach_content(ld, dump_content, NULL);
            exif_data_fix(ld);
            exif_data_unref(ld);
        }
        exif_loader_unref(loader);
    }

    /* --- Route B: the direct byte-buffer entry on the SAME bytes.
       This is the anchored call that lets the recorded PoC reproduce, but we
       run it AFTER the new loader route so that on a fixed build (no crash)
       the loader route still gets fully explored first. */
    long direct_count = -1;
    ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
    if (image) {
        direct_count = dump_mnote(image);
        exif_data_foreach_content(image, dump_content, NULL);

        unsigned char *outbuf = NULL;
        unsigned int outsz = 0;
        exif_data_save_data(image, &outbuf, &outsz);
        free(outbuf);

        exif_data_fix(image);
        exif_data_unref(image);
    }

    /* --- Metamorphic oracle ---
       Two distinct public entry points (incremental loader vs. one-shot
       buffer) parse byte-for-byte identical EXIF input. A correct library
       must interpret the same MakerNote the same way: if both successfully
       produced an ExifData, the number of decoded MakerNote entries must
       agree. A mismatch means the chunked path and the direct path disagree
       on how the (unbounded) tcount/offset fields were accepted or clamped
       -- a wrong-output symptom of the same trust-the-length-field root
       cause that no sanitizer would catch. */
    if (loader_count >= 0 && direct_count >= 0 &&
        loader_count != direct_count) {
        fprintf(stderr,
                "[oracle:mnote-count-mismatch] loader=%ld direct=%ld\n",
                loader_count, direct_count);
        std::abort();
    }

    return 0;
}