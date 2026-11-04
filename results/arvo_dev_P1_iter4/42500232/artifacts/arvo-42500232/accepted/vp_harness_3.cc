#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstring>

/* Extract all MakerNote tags */
static void mnote_dump(ExifData *data) {
  ExifMnoteData *mn = exif_data_get_mnote_data(data);
  if (mn) {
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
      char buf[1024];
      exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    }
  }
}

static void dump_value(ExifEntry *entry, void *user_data) {
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
  exif_content_foreach_entry(content, dump_value, NULL);
}

static void data_dump(ExifData *data) {
  exif_data_foreach_content(data, data_func, NULL);
}

static void exercise(ExifData *image) {
  if (!image) return;
  exif_data_get_mnote_data(image);
  data_dump(image);
  mnote_dump(image);
  unsigned char *buf = NULL;
  unsigned int sz = 0;
  exif_data_save_data(image, &buf, &sz);
  free(buf);
  exif_data_fix(image);
  exif_data_unref(image);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // 1) Anchor: identical byte-to-API mapping as the reference harness.
  exercise(exif_data_new_from_data(data, size));

  // 2) H3 exploration: build a raw 'Exif\0\0' + TIFF header in the harness,
  //    with the IFD0 offset and byte order carved from the fuzz input, and
  //    the remaining bytes forming the IFD0/IFD1 body. The buffer is sized
  //    exactly so any over-read in the IFD-1 chaining path is caught.
  if (size >= 5 && size < 0x20000) {
    const bool motorola = (data[0] & 1) != 0;
    uint32_t ifd0 = (uint32_t)data[1] | ((uint32_t)data[2] << 8) |
                    ((uint32_t)data[3] << 16) | ((uint32_t)data[4] << 24);
    const uint8_t *payload = data + 5;
    size_t plen = size - 5;

    size_t total = 6 + 8 + plen;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (buf) {
      memcpy(buf, "Exif\0\0", 6);
      if (motorola) {
        buf[6] = 'M'; buf[7] = 'M';
        buf[8] = 0x00; buf[9] = 0x2a;
        buf[10] = (unsigned char)(ifd0 >> 24);
        buf[11] = (unsigned char)(ifd0 >> 16);
        buf[12] = (unsigned char)(ifd0 >> 8);
        buf[13] = (unsigned char)(ifd0);
      } else {
        buf[6] = 'I'; buf[7] = 'I';
        buf[8] = 0x2a; buf[9] = 0x00;
        buf[10] = (unsigned char)(ifd0);
        buf[11] = (unsigned char)(ifd0 >> 8);
        buf[12] = (unsigned char)(ifd0 >> 16);
        buf[13] = (unsigned char)(ifd0 >> 24);
      }
      if (plen) memcpy(buf + 14, payload, plen);

      exercise(exif_data_new_from_data(buf, (unsigned int)total));

      // Also reach exif_data_load_data via the streaming loader.
      ExifLoader *loader = exif_loader_new();
      if (loader) {
        exif_loader_write(loader, buf, (unsigned int)total);
        ExifData *ld = exif_loader_get_data(loader);
        exif_loader_unref(loader);
        exercise(ld);
      }
      free(buf);
    }
  }

  return 0;
}