#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Walk all content/entries to exercise the IFD entries parsed by
   exif_data_load_data_content / exif_get_short along the TIFF IFD chain. */
static void dump_value(ExifEntry *entry, void *user_data) {
  char buf[256];
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
  exif_content_foreach_entry(content, dump_value, NULL);
}

static void data_dump(ExifData *data) {
  exif_data_foreach_content(data, data_func, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

  /* ---- ROUTE A: the streaming loader public entry point ----
     exif_loader_write() + exif_loader_get_data() reach exif_data_load_data()
     (and thus the TIFF IFD offset chain + interpret_maker_note) via a path
     the direct-from-data harness does not take. Feed the PoC bytes VERBATIM:
     the loader concatenates writes and ultimately parses the same bytes. */
  ExifLoader *loader = exif_loader_new();
  if (loader) {
    exif_loader_write(loader, const_cast<unsigned char *>(data),
                      (unsigned int) size);
    ExifData *ldata = exif_loader_get_data(loader);
    if (ldata) {
      /* Drive the IFD-walked content through value extraction so the
         fixed-build exploration runs deeper than just parsing. */
      exif_data_foreach_content(ldata, data_func, NULL);
      ExifMnoteData *mn = exif_data_get_mnote_data(ldata);
      if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
          char buf[256];
          exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        }
      }
      exif_data_unref(ldata);
    }
    exif_loader_unref(loader);
  }

  /* ---- ROUTE B: the PoC's own anchor ----
     Keep the reference harness's exact byte-to-API mapping so the recorded
     PoC still reaches exif_data_load_data -> (IFD chain) -> exif_get_short
     -> exif_get_sshort. This is the direct TIFF IFD offset-chain route (H3). */
  ExifData *image = exif_data_new_from_data(data, (unsigned int) size);
  if (image) {
    /* Exercise the IFD-walking value readers along the offset chain. */
    exif_data_get_mnote_data(image);
    data_dump(image);

    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (mn) {
      int num = exif_mnote_data_count(mn);
      for (int i = 0; i < num; ++i) {
        char buf[256];
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
      }
    }

    unsigned char *buf = NULL;
    unsigned int sz = 0;
    exif_data_save_data(image, &buf, &sz);
    if (buf) free(buf);

    exif_data_fix(image);
    exif_data_unref(image);
  }

  return 0;
}