#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstdio>
#include <cstring>

// Canon MakerNote route (H2): build an Exif container whose IFD0 carries
// Make="Canon" and whose Exif IFD carries a MakerNote (0x927C) laid out as a
// Canon IFD. The fuzzer owns the byte order, the Canon tag count and every
// 12-byte entry (tag/format/components/offset). We then re-enter the loader
// through the public exif_mnote_data_load() with a DIFFERENT buffer (the raw
// fuzz bytes) while the mnote keeps the offset learned from the first parse,
// which is exactly the "offset/size trusted vs buf_size" assumption.

static void put16(unsigned char *p, uint16_t v, bool mm) {
  if (mm) { p[0] = (unsigned char)(v >> 8); p[1] = (unsigned char)v; }
  else    { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
}
static void put32(unsigned char *p, uint32_t v, bool mm) {
  if (mm) {
    p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);  p[3] = (unsigned char)v;
  } else {
    p[0] = (unsigned char)v;         p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24);
  }
}

static void mnote_walk(ExifMnoteData *mn) {
  if (!mn) return;
  unsigned int num = exif_mnote_data_count(mn);
  for (unsigned int i = 0; i < num; ++i) {
    char buf[1024];
    exif_mnote_data_get_name(mn, i);
    exif_mnote_data_get_title(mn, i);
    exif_mnote_data_get_description(mn, i);
    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
  }
}

static void dump_value(ExifEntry *entry, void *) {
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}
static void data_func(ExifContent *content, void *) {
  exif_content_foreach_entry(content, dump_value, NULL);
}

static void canon_route(const uint8_t *data, size_t size) {
  if (size < 3) return;
  const bool mm = (data[0] & 1) != 0;
  const uint16_t tcount = (uint16_t)(data[1] | (data[2] << 8));  // full range
  const uint8_t *rest = data + 3;
  size_t rest_len = size - 3;
  if (rest_len > 4096) rest_len = 4096;

  const size_t mn_off = 62;                 // relative to TIFF header
  const size_t mn_len = 2 + rest_len;       // Canon count + entries/data
  const size_t total = 6 + mn_off + mn_len;
  unsigned char *b = (unsigned char *)calloc(1, total);
  if (!b) return;

  memcpy(b, "Exif\0\0", 6);
  unsigned char *t = b + 6;
  t[0] = t[1] = mm ? 'M' : 'I';
  put16(t + 2, 0x002a, mm);
  put32(t + 4, 8, mm);
  // IFD0 at 8: 2 entries
  put16(t + 8, 2, mm);
  // Make (ASCII, 6) -> offset 38
  put16(t + 10, 0x010f, mm); put16(t + 12, 2, mm);
  put32(t + 14, 6, mm);      put32(t + 18, 38, mm);
  // ExifIfdPointer (LONG, 1) -> 44
  put16(t + 22, 0x8769, mm); put16(t + 24, 4, mm);
  put32(t + 26, 1, mm);      put32(t + 30, 44, mm);
  put32(t + 34, 0, mm);      // next IFD
  memcpy(t + 38, "Canon\0", 6);
  // Exif IFD at 44: 1 entry
  put16(t + 44, 1, mm);
  put16(t + 46, 0x927c, mm); put16(t + 48, 7, mm);
  put32(t + 50, (uint32_t)mn_len, mm); put32(t + 54, (uint32_t)mn_off, mm);
  put32(t + 58, 0, mm);
  // Canon MakerNote at 62
  put16(t + mn_off, tcount, mm);
  if (rest_len) memcpy(t + mn_off + 2, rest, rest_len);

  ExifData *ed = exif_data_new_from_data(b, (unsigned int)total);
  if (ed) {
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (mn) {
      mnote_walk(mn);
      // Re-entrant load with a mismatched buffer: the raw fuzz bytes,
      // while n->offset still comes from the built container.
      exif_mnote_data_load(mn, data, (unsigned int)size);
      mnote_walk(mn);
      // And once more with a truncated copy of the container itself.
      unsigned int cut = (unsigned int)(6 + mn_off + (rest_len ? rest[0] % mn_len : 0));
      if (cut > total) cut = (unsigned int)total;
      exif_mnote_data_load(mn, b, cut);
      mnote_walk(mn);
      unsigned char *sbuf = NULL;
      unsigned int ssz = 0;
      exif_mnote_data_save(mn, &sbuf, &ssz);
      free(sbuf);
    }
    exif_data_foreach_content(ed, data_func, NULL);
    unsigned char *obuf = NULL;
    unsigned int osz = 0;
    exif_data_save_data(ed, &obuf, &osz);
    free(obuf);
    exif_data_unref(ed);
  }
  free(b);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // New route first: Canon MakerNote container + re-entrant mnote load.
  canon_route(data, size);

  // Anchor: same bytes-to-API mapping as the reference harness.
  ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
  if (image) {
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    exif_data_foreach_content(image, data_func, NULL);
    mnote_walk(mn);
    unsigned char *buf = NULL;
    unsigned int sz = 0;
    exif_data_save_data(image, &buf, &sz);
    free(buf);
    exif_data_fix(image);
    exif_data_unref(image);
  }
  return 0;
}