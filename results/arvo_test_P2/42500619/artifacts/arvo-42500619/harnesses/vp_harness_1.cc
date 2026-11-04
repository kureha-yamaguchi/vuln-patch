#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstring>

/* Walk every MakerNote entry through all of the public accessors.
 * For an Apple MakerNote this touches the entries[] array that
 * exif_mnote_data_apple_load() filled in, including entries that
 * were skipped ("continue") and so have NULL data / zero size. */
static void mnote_walk(ExifData *data) {
  ExifMnoteData *mn = exif_data_get_mnote_data(data);
  if (!mn) return;
  unsigned int num = exif_mnote_data_count(mn);
  for (unsigned int i = 0; i < num; ++i) {
    char buf[1024];
    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    /* Tiny buffers exercise truncation paths in get_value. */
    char small[4];
    exif_mnote_data_get_value(mn, i, small, sizeof(small));
    char one[1];
    exif_mnote_data_get_value(mn, i, one, sizeof(one));
    (void)exif_mnote_data_get_id(mn, i);
    (void)exif_mnote_data_get_name(mn, i);
    (void)exif_mnote_data_get_title(mn, i);
    (void)exif_mnote_data_get_description(mn, i);
  }
  /* Out-of-range indices must be rejected gracefully. */
  char buf[64];
  exif_mnote_data_get_value(mn, num, buf, sizeof(buf));
  (void)exif_mnote_data_get_name(mn, num);
  (void)exif_mnote_data_get_title(mn, num);
  (void)exif_mnote_data_get_description(mn, num);
}

static void dump_value(ExifEntry *entry, void *) {
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *) {
  exif_content_foreach_entry(content, dump_value, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same bytes-to-API mapping as the reference harness: the whole input
  // goes straight into exif_data_new_from_data -> exif_data_load_data ->
  // interpret_maker_note -> exif_mnote_data_load -> apple_load.
  ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
  if (!image) return 0;

  mnote_walk(image);
  exif_data_foreach_content(image, data_func, NULL);

  // Re-entrant load on the same ExifData: apple_load frees and refills
  // its entries; drive the MakerNote loader a second time over the input.
  exif_data_load_data(image, data, (unsigned int)size);
  mnote_walk(image);

  // Round trip: serialize, then parse the serialized blob again. The
  // re-serialized MakerNote has a new offset_mnote, giving apple_load a
  // different d->offset / buf_size combination for the same entries.
  unsigned char *buf = NULL;
  unsigned int sz = 0;
  exif_data_save_data(image, &buf, &sz);
  if (buf && sz) {
    ExifData *again = exif_data_new_from_data(buf, sz);
    if (again) {
      mnote_walk(again);
      exif_data_foreach_content(again, data_func, NULL);
      exif_data_unref(again);
    }
  }
  free(buf);

  exif_data_fix(image);
  mnote_walk(image);
  exif_data_unref(image);
  return 0;
}