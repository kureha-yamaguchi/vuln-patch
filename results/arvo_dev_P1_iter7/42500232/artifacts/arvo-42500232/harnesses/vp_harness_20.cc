#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <libexif/exif-utils.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

static void put16(uint8_t *p, uint16_t v, bool mm) {
  if (mm) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
  else    { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
}
static void put32(uint8_t *p, uint32_t v, bool mm) {
  if (mm) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
  else    { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
}

static void mnote_dump(ExifData *data) {
  ExifMnoteData *mn = exif_data_get_mnote_data(data);
  if (!mn) return;
  int num = exif_mnote_data_count(mn);
  for (int i = 0; i < num; ++i) {
    char buf[1024];
    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
  }
}

/* Round-trip oracle on byte-order swapping of every entry's payload. */
static void swap_check(ExifEntry *e, void *) {
  if (!e || !e->data || !e->size) return;
  unsigned char fs = exif_format_get_size(e->format);
  if (!fs) return;
  unsigned int n = e->components;
  if (n > e->size / fs) n = e->size / fs;
  if (!n) return;
  unsigned char *tmp = (unsigned char *)malloc(e->size);
  if (!tmp) return;
  memcpy(tmp, e->data, e->size);
  exif_array_set_byte_order(e->format, tmp, n, EXIF_BYTE_ORDER_INTEL,
                            EXIF_BYTE_ORDER_MOTOROLA);
  exif_array_set_byte_order(e->format, tmp, n, EXIF_BYTE_ORDER_MOTOROLA,
                            EXIF_BYTE_ORDER_INTEL);
  if (memcmp(tmp, e->data, e->size) != 0) {
    fprintf(stderr,
            "[oracle:byteorder-roundtrip] format %d n=%u not restored\n",
            (int)e->format, n);
    free(tmp);
    abort();
  }
  free(tmp);
  char vb[256];
  exif_entry_get_value(e, vb, sizeof(vb));
}

static void content_func(ExifContent *c, void *u) {
  exif_content_foreach_entry(c, swap_check, u);
}

static void canon_route(const uint8_t *data, size_t size) {
  if (size < 1) return;
  uint8_t flags = data[0];
  const uint8_t *body = data + 1;
  size_t blen = size - 1;
  const size_t kMax = 0xfff0 - 6 - 62;
  if (blen > kMax) blen = kMax;
  size_t mnlen = blen < 6 ? 6 : blen;

  bool mm = (flags & 0x80) != 0;
  size_t total = 6 + 62 + mnlen;
  uint8_t *b = (uint8_t *)calloc(total, 1);
  if (!b) return;
  memcpy(b, "Exif\0\0", 6);
  uint8_t *t = b + 6;
  t[0] = t[1] = mm ? 'M' : 'I';
  put16(t + 2, 0x2a, mm);
  put32(t + 4, 8, mm);
  /* IFD0 */
  put16(t + 8, 2, mm);
  put16(t + 10, 0x010f, mm); put16(t + 12, 2, mm); put32(t + 14, 6, mm); put32(t + 18, 38, mm);
  put16(t + 22, 0x8769, mm); put16(t + 24, 4, mm); put32(t + 26, 1, mm); put32(t + 30, 44, mm);
  put32(t + 34, 0, mm);
  memcpy(t + 38, "Canon\0", 6);
  /* Exif IFD */
  put16(t + 44, 1, mm);
  put16(t + 46, 0x927c, mm); put16(t + 48, 7, mm);
  put32(t + 50, (uint32_t)mnlen, mm); put32(t + 54, 62, mm);
  put32(t + 58, 0, mm);
  if (blen) memcpy(t + 62, body, blen);

  ExifData *ed = exif_data_new();
  if (ed) {
    if (flags & 1) exif_data_unset_option(ed, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
    if (flags & 2) exif_data_set_option(ed, EXIF_DATA_OPTION_DONT_CHANGE_MAKER_NOTE);
    if (flags & 4) exif_data_unset_option(ed, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
    exif_data_load_data(ed, b, (unsigned int)total);

    ExifEntry *mn = exif_content_get_entry(ed->ifd[EXIF_IFD_EXIF], EXIF_TAG_MAKER_NOTE);
    (void)mn;
    mnote_dump(ed);
    exif_data_foreach_content(ed, content_func, NULL);

    exif_data_set_byte_order(ed, mm ? EXIF_BYTE_ORDER_INTEL : EXIF_BYTE_ORDER_MOTOROLA);
    mnote_dump(ed);

    unsigned char *out = NULL;
    unsigned int osz = 0;
    exif_data_save_data(ed, &out, &osz);
    free(out);
    exif_data_unref(ed);
  }
  free(b);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* New route: Canon MakerNote container built around the fuzz bytes. */
  canon_route(data, size);

  /* Anchor: same bytes-to-API mapping as the reference harness. */
  ExifData *image = exif_data_new_from_data(data, size);
  if (image) {
    exif_data_foreach_content(image, content_func, NULL);
    mnote_dump(image);
    exif_data_unref(image);
  }
  return 0;
}