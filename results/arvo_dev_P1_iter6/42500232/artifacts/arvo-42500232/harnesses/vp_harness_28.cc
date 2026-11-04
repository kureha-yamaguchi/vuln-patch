#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

static void mnote_dump(ExifMnoteData *mn) {
  if (!mn) return;
  unsigned int num = exif_mnote_data_count(mn);
  for (unsigned int i = 0; i < num; ++i) {
    char buf[1024];
    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    exif_mnote_data_get_name(mn, i);
    exif_mnote_data_get_title(mn, i);
    exif_mnote_data_get_description(mn, i);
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

static void data_dump(ExifData *data) {
  exif_data_foreach_content(data, data_func, NULL);
}

static void put16(std::vector<unsigned char> &v, size_t at, unsigned int x) {
  v[at] = (unsigned char)(x & 0xff);
  v[at + 1] = (unsigned char)((x >> 8) & 0xff);
}
static void put32(std::vector<unsigned char> &v, size_t at, unsigned int x) {
  v[at] = (unsigned char)(x & 0xff);
  v[at + 1] = (unsigned char)((x >> 8) & 0xff);
  v[at + 2] = (unsigned char)((x >> 16) & 0xff);
  v[at + 3] = (unsigned char)((x >> 24) & 0xff);
}

/* Build an Exif blob whose Exif-IFD MakerNote is Olympus-family identified. */
static void olympus_route(const uint8_t *data, size_t size) {
  if (size < 2) return;
  unsigned char sel = data[0];
  unsigned char gap = data[1];
  const uint8_t *body = data + 2;
  size_t blen = size - 2;
  if (blen > 2048) blen = 2048;

  /* Variant header */
  static const char *hdrs[] = {"OLYMP\0", "OLYMPUS\0", "SANYO\0", "EPSON\0",
                               "Nikon\0\x01", "Nikon\0\x02", "\x00\x1b"};
  static const size_t hlen[] = {6, 8, 6, 6, 7, 7, 2};
  unsigned int v = sel % 7;

  std::vector<unsigned char> mnote;
  mnote.insert(mnote.end(), (const unsigned char *)hdrs[v],
               (const unsigned char *)hdrs[v] + hlen[v]);
  mnote.insert(mnote.end(), body, body + blen);
  if (mnote.size() < 8) mnote.resize(8, 0);

  /* Layout relative to TIFF start (T):
     T0  : II 2A 00 08000000
     T8  : IFD0: 1 entry (ExifIfdPointer -> 26), next 0
     T26 : ExifIFD: 1 entry (MakerNote UNDEFINED, count, offset), next 0
     T44 : gap bytes, then maker note */
  size_t tiff_len = 44 + gap + mnote.size();
  std::vector<unsigned char> blob(6 + tiff_len, 0);
  memcpy(&blob[0], "Exif\0\0", 6);
  size_t T = 6;
  blob[T + 0] = 'I';
  blob[T + 1] = 'I';
  put16(blob, T + 2, 0x2a);
  put32(blob, T + 4, 8);
  put16(blob, T + 8, 1);
  put16(blob, T + 10, 0x8769);
  put16(blob, T + 12, 4);
  put32(blob, T + 14, 1);
  put32(blob, T + 18, 26);
  put32(blob, T + 22, 0);
  put16(blob, T + 26, 1);
  put16(blob, T + 28, 0x927c);
  put16(blob, T + 30, 7);
  put32(blob, T + 32, (unsigned int)mnote.size());
  put32(blob, T + 36, 44u + gap);
  put32(blob, T + 40, 0);
  /* gap filled with fuzz-derived bytes to vary layout */
  for (unsigned int i = 0; i < gap; ++i)
    blob[T + 44 + i] = (unsigned char)(body[i % (blen ? blen : 1)] ^ 0x5a) * (blen ? 1 : 0);
  memcpy(&blob[T + 44 + gap], mnote.data(), mnote.size());

  ExifData *ed = exif_data_new_from_data(blob.data(), (unsigned int)blob.size());
  if (!ed) return;
  ExifMnoteData *mn = exif_data_get_mnote_data(ed);
  if (mn) {
    mnote_dump(mn);
    /* Re-load the (still owned) Olympus maker-note object with the raw fuzz
       bytes: offset retained from the blob, buffer/size from the input. */
    exif_mnote_data_load(mn, data, (unsigned int)size);
    mnote_dump(mn);
    /* And re-load with the maker-note slice itself. */
    exif_mnote_data_load(mn, mnote.data(), (unsigned int)mnote.size());
    mnote_dump(mn);
  }
  exif_data_unref(ed);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* New route: Olympus/Nikon/Sanyo/Epson maker-note loader with fuzz-owned
     version, count and offsets, plus direct public exif_mnote_data_load. */
  olympus_route(data, size);

  /* Anchor: same byte mapping as the reference harness. */
  ExifData *image = exif_data_new_from_data(data, size);
  if (image) {
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    data_dump(image);
    mnote_dump(mn);
    unsigned char *buf = NULL;
    unsigned int sz = 0;
    exif_data_save_data(image, &buf, &sz);
    free(buf);
    exif_data_fix(image);
    exif_data_unref(image);
  }
  return 0;
}