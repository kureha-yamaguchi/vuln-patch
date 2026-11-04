#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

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
  (void)user_data;
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
  exif_content_foreach_entry(content, dump_value, user_data);
}

/* Build an Exif blob whose ExifIFD carries an Olympus-family MakerNote
 * whose header is chosen by the fuzzer and whose body is fuzz bytes. */
static void olympus_route(const uint8_t *data, size_t size) {
  if (size < 2) return;
  unsigned char sel = data[0] % 7;
  unsigned char ver = data[1];
  const uint8_t *payload = data + 2;
  size_t plen = size - 2;
  if (plen > 4096) plen = 4096;

  unsigned char hdr[16];
  size_t hlen = 0;
  switch (sel) {
    case 0: memcpy(hdr, "OLYMP\0\x01\x00", 8); hlen = 8; break;
    case 1: memcpy(hdr, "OLYMPUS\0II\x03\x00", 12); hlen = 12; break;
    case 2: memcpy(hdr, "SANYO\0\x01\x00", 8); hlen = 8; break;
    case 3: memcpy(hdr, "EPSON\0\x01\x00", 8); hlen = 8; break;
    case 4: memcpy(hdr, "Nikon\0\x01\x00", 8); hlen = 8; break;
    case 5: memcpy(hdr, "Nikon\0\x02\x10\x00\x00II\x2a\x00", 14); hlen = 14; break;
    default:
      memcpy(hdr, "Nikon\0", 6);
      hdr[6] = ver;   /* fuzzer owns version byte, unclamped */
      hdr[7] = 0;
      hlen = 8;
      break;
  }

  const size_t tiff = 6;
  const size_t mn_off = 44; /* relative to TIFF header */
  size_t mnlen = hlen + plen;
  std::vector<unsigned char> b(tiff + mn_off + mnlen, 0);
  memcpy(&b[0], "Exif\0\0", 6);
  memcpy(&b[tiff], "II\x2a\x00", 4);
  put32(b, tiff + 4, 8);
  /* IFD0 at 8: one entry -> ExifIFD pointer */
  put16(b, tiff + 8, 1);
  put16(b, tiff + 10, 0x8769);
  put16(b, tiff + 12, 4);
  put32(b, tiff + 14, 1);
  put32(b, tiff + 18, 26);
  put32(b, tiff + 22, 0);
  /* ExifIFD at 26: one entry -> MakerNote */
  put16(b, tiff + 26, 1);
  put16(b, tiff + 28, 0x927c);
  put16(b, tiff + 30, 7);
  put32(b, tiff + 32, (unsigned int)mnlen);
  put32(b, tiff + 36, (unsigned int)mn_off);
  put32(b, tiff + 40, 0);
  memcpy(&b[tiff + mn_off], hdr, hlen);
  if (plen) memcpy(&b[tiff + mn_off + hlen], payload, plen);

  ExifData *ed = exif_data_new_from_data(b.data(), (unsigned int)b.size());
  if (!ed) return;
  ExifMnoteData *md = exif_data_get_mnote_data(ed);
  if (md) {
    int num = exif_mnote_data_count(md);
    for (int i = 0; i < num; ++i) {
      char buf[256];
      exif_mnote_data_get_value(md, i, buf, sizeof(buf));
    }
    /* New route: re-load the Olympus MakerNote parser directly with the
     * raw fuzz bytes (offset retained from the container), so the
     * loader sees a buffer whose size is unrelated to its stored offset. */
    exif_mnote_data_load(md, data, (unsigned int)size);
    num = exif_mnote_data_count(md);
    for (int i = 0; i < num; ++i) {
      char buf[256];
      exif_mnote_data_get_value(md, i, buf, sizeof(buf));
    }
    /* And again with a truncated copy of the container. */
    size_t cut = b.size() > 1 ? (size_t)(data[size - 1]) % b.size() : 0;
    if (cut) {
      unsigned char *t = (unsigned char *)malloc(cut);
      if (t) {
        memcpy(t, b.data(), cut);
        exif_mnote_data_load(md, t, (unsigned int)cut);
        num = exif_mnote_data_count(md);
        for (int i = 0; i < num; ++i) {
          char buf[256];
          exif_mnote_data_get_value(md, i, buf, sizeof(buf));
        }
        free(t);
      }
    }
  }
  exif_data_unref(ed);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  olympus_route(data, size);

  // Anchor: same byte-to-API mapping as the reference harness.
  auto image = exif_data_new_from_data(data, size);
  if (image) {
    exif_data_get_mnote_data(image);
    exif_data_foreach_content(image, data_func, NULL);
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