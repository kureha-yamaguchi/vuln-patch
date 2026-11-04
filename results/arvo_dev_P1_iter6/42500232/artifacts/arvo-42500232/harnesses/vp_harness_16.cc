#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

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

static void put16le(std::vector<unsigned char> &v, uint16_t x) {
  v.push_back(x & 0xff);
  v.push_back((x >> 8) & 0xff);
}
static void put32le(std::vector<unsigned char> &v, uint32_t x) {
  v.push_back(x & 0xff);
  v.push_back((x >> 8) & 0xff);
  v.push_back((x >> 16) & 0xff);
  v.push_back((x >> 24) & 0xff);
}

/* Route 1: feed the raw bytes through the incremental ExifLoader, pull the
 * collected buffer out with exif_loader_get_buf and parse it explicitly. */
static void loader_route(const uint8_t *data, size_t size) {
  ExifLoader *loader = exif_loader_new();
  if (!loader) return;
  exif_loader_write(loader, (unsigned char *)data, (unsigned int)size);
  const unsigned char *lbuf = NULL;
  unsigned int lsz = 0;
  exif_loader_get_buf(loader, &lbuf, &lsz);
  if (lbuf && lsz) {
    ExifData *ed = exif_data_new();
    if (ed) {
      exif_data_load_data(ed, lbuf, lsz);
      mnote_dump(ed);
      exif_data_unref(ed);
    }
  }
  exif_loader_reset(loader);
  exif_loader_unref(loader);
}

/* Route 2: build an Exif container whose EXIF sub-IFD carries an Apple
 * MakerNote; the fuzzer owns the byte order marker, tag count and entries. */
static void apple_route(const uint8_t *data, size_t size) {
  if (size < 1) return;
  uint8_t sel = data[0];
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;
  if (plen > 4096) plen = 4096;

  std::vector<unsigned char> mn;
  const char hdr[] = "Apple iOS";
  mn.insert(mn.end(), hdr, hdr + 10); /* includes NUL */
  mn.push_back(0x00);
  mn.push_back(0x01);
  if (sel & 1) { mn.push_back('M'); mn.push_back('M'); }
  else { mn.push_back('I'); mn.push_back('I'); }
  mn.insert(mn.end(), payload, payload + plen);

  std::vector<unsigned char> b;
  const unsigned char exifhdr[6] = {'E', 'x', 'i', 'f', 0, 0};
  b.insert(b.end(), exifhdr, exifhdr + 6);
  b.push_back('I'); b.push_back('I'); put16le(b, 0x2a); put32le(b, 8);
  /* IFD0 at 8 */
  put16le(b, 1);
  put16le(b, 0x8769); put16le(b, 4); put32le(b, 1); put32le(b, 26);
  put32le(b, 0);
  /* EXIF IFD at 26 */
  put16le(b, 1);
  put16le(b, 0x927c); put16le(b, 7); put32le(b, (uint32_t)mn.size()); put32le(b, 44);
  put32le(b, 0);
  /* MakerNote at 44 */
  b.insert(b.end(), mn.begin(), mn.end());

  ExifData *ed = exif_data_new_from_data(b.data(), (unsigned int)b.size());
  if (ed) {
    exif_data_ref(ed);
    mnote_dump(ed);
    exif_data_unref(ed);
    exif_data_unref(ed);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  loader_route(data, size);
  apple_route(data, size);

  /* Anchor: same byte-to-API mapping as the reference harness. */
  ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
  if (image) {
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
  return 0;
}