#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstring>

/* Walk every MakerNote entry through all public accessors. */
static void mnote_walk(ExifData *data) {
  ExifMnoteData *mn = exif_data_get_mnote_data(data);
  if (!mn) return;
  unsigned int num = exif_mnote_data_count(mn);
  for (unsigned int i = 0; i < num; ++i) {
    char buf[1024];
    exif_mnote_data_get_id(mn, i);
    exif_mnote_data_get_name(mn, i);
    exif_mnote_data_get_title(mn, i);
    exif_mnote_data_get_description(mn, i);
    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    /* Also a tiny output buffer to stress truncation paths. */
    char small[4];
    exif_mnote_data_get_value(mn, i, small, sizeof(small));
  }
}

static void dump_value(ExifEntry *entry, void *user_data) {
  (void)user_data;
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
  exif_content_foreach_entry(content, dump_value, user_data);
}

/* Save the parsed data and re-parse it: the MakerNote is re-serialised
 * with new offsets and goes back through interpret_maker_note / the
 * apple loader with a different layout. */
static void save_and_reload(ExifData *image) {
  unsigned char *buf = NULL;
  unsigned int sz = 0;
  exif_data_save_data(image, &buf, &sz);
  if (buf && sz) {
    ExifData *again = exif_data_new_from_data(buf, sz);
    if (again) {
      mnote_walk(again);
      exif_data_unref(again);
    }
  }
  free(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > (1u << 20)) return 0;

  /* Route 1: the direct path, exactly like the reference harness. */
  ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
  if (image) {
    mnote_walk(image);
    exif_data_foreach_content(image, data_func, NULL);
    save_and_reload(image);

    /* Flip byte order: propagates into the MakerNote, then save/reload. */
    ExifByteOrder bo = exif_data_get_byte_order(image);
    exif_data_set_byte_order(image, bo == EXIF_BYTE_ORDER_INTEL
                                        ? EXIF_BYTE_ORDER_MOTOROLA
                                        : EXIF_BYTE_ORDER_INTEL);
    mnote_walk(image);
    save_and_reload(image);

    exif_data_fix(image);
    mnote_walk(image);
    exif_data_unref(image);
  }

  /* Route 2: explicit exif_data_new + options + exif_data_load_data.
   * Option choice comes from the last byte; the payload is untouched. */
  {
    ExifData *d = exif_data_new();
    if (d) {
      uint8_t sel = data[size - 1];
      if (sel & 1)
        exif_data_unset_option(d, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
      else
        exif_data_set_option(d, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
      if (sel & 2)
        exif_data_unset_option(d, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
      else
        exif_data_set_option(d, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
      if (sel & 4)
        exif_data_set_option(d, EXIF_DATA_OPTION_DONT_CHANGE_MAKER_NOTE);
      exif_data_load_data(d, data, (unsigned int)size);
      mnote_walk(d);
      save_and_reload(d);
      exif_data_unref(d);
    }
  }

  /* Route 3: the ExifLoader path (exif_loader_get_data -> exif_data_load_data). */
  {
    unsigned char *copy = (unsigned char *)malloc(size);
    if (copy) {
      memcpy(copy, data, size);
      ExifLoader *loader = exif_loader_new();
      if (loader) {
        /* Feed in two chunks to exercise the incremental state machine. */
        unsigned int half = (unsigned int)(size / 2);
        if (exif_loader_write(loader, copy, half))
          exif_loader_write(loader, copy + half, (unsigned int)size - half);
        ExifData *ld = exif_loader_get_data(loader);
        if (ld) {
          mnote_walk(ld);
          exif_data_unref(ld);
        }
        exif_loader_unref(loader);
      }
      free(copy);
    }
  }

  return 0;
}