#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstring>

// Harness for H2: drive exif_data_load_data_content (IFD walker) with
// fuzz-controlled IFD0 offset, entry count and sub-IFD pointer offsets.
// The whole range of each field is given to the fuzzer (no clamping), and
// the buffer handed to the library is heap-allocated at its exact size so
// any read past ds is visible to ASan.

static void put16(unsigned char *p, uint16_t v, bool motorola) {
  if (motorola) { p[0] = v >> 8; p[1] = v & 0xff; }
  else          { p[0] = v & 0xff; p[1] = v >> 8; }
}

static void put32(unsigned char *p, uint32_t v, bool motorola) {
  if (motorola) {
    p[0] = v >> 24; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
  } else {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = v >> 24;
  }
}

static uint32_t rd32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static void dump_value(ExifEntry *entry, void *) {
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *) {
  exif_content_foreach_entry(content, dump_value, NULL);
}

static void exercise(ExifData *image) {
  if (!image) return;
  exif_data_foreach_content(image, data_func, NULL);
  ExifMnoteData *mn = exif_data_get_mnote_data(image);
  if (mn) {
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
      char buf[1024];
      exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    }
  }
  unsigned char *out = NULL;
  unsigned int sz = 0;
  exif_data_save_data(image, &out, &sz);
  free(out);
  exif_data_fix(image);
  exif_data_unref(image);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return 0;
  const uint8_t mode = data[0];

  // Raw passthrough: keeps reference-harness seeds (including the PoC) usable.
  if (mode & 4) {
    unsigned char *raw = (unsigned char *)malloc(size - 1 ? size - 1 : 1);
    if (!raw) return 0;
    memcpy(raw, data + 1, size - 1);
    exercise(exif_data_new_from_data(raw, (unsigned int)(size - 1)));
    free(raw);
    return 0;
  }

  const size_t HDR = 1 + 4 + 2 + 12;
  if (size < HDR) return 0;

  const bool motorola = (mode & 1) != 0;
  const bool structured = (mode & 2) != 0;
  const uint32_t ifd0_off = rd32(data + 1);          // full 32-bit range
  const uint16_t count = (uint16_t)(data[5] | (data[6] << 8));  // full 16-bit
  const uint32_t p[3] = {rd32(data + 7), rd32(data + 11), rd32(data + 15)};
  const uint8_t *payload = data + HDR;
  const size_t plen = size - HDR;

  const size_t ifd_len = structured ? (2 + 3 * 12 + 4) : 0;
  const size_t total = 6 + 8 + ifd_len + plen;
  unsigned char *buf = (unsigned char *)malloc(total);
  if (!buf) return 0;

  // "Exif\0\0"
  static const unsigned char hdr[6] = {'E', 'x', 'i', 'f', 0, 0};
  memcpy(buf, hdr, 6);
  unsigned char *tiff = buf + 6;
  tiff[0] = tiff[1] = motorola ? 'M' : 'I';
  put16(tiff + 2, 0x002a, motorola);
  put32(tiff + 4, ifd0_off, motorola);

  if (structured) {
    // IFD at tiff+8 with fuzz-chosen count (may exceed the 3 written entries)
    // and sub-IFD pointer entries whose offsets are fully fuzz-controlled.
    unsigned char *ifd = tiff + 8;
    put16(ifd, count, motorola);
    static const uint16_t tags[3] = {0x8769 /* EXIF */, 0x8825 /* GPS */,
                                     0xa005 /* Interop */};
    for (int i = 0; i < 3; i++) {
      unsigned char *e = ifd + 2 + 12 * i;
      put16(e, tags[(i + (mode >> 3)) % 3], motorola);
      put16(e + 2, 4 /* LONG */, motorola);
      put32(e + 4, 1, motorola);
      put32(e + 8, p[i], motorola);
    }
    put32(ifd + 2 + 36, (mode & 0x80) ? p[2] ^ p[0] : 0, motorola);
  }
  if (plen) memcpy(tiff + 8 + ifd_len, payload, plen);

  // Unstructured mode: if the fuzz-chosen IFD0 location lies within the
  // buffer, stamp the fuzz-chosen entry count there.
  if (!structured && (uint64_t)ifd0_off + 2 <= (uint64_t)(total - 6)) {
    put16(tiff + ifd0_off, count, motorola);
  }

  exercise(exif_data_new_from_data(buf, (unsigned int)total));

  // Second pass: same bytes but truncated so the declared offsets/counts
  // overshoot the real length by a fuzz-controlled amount.
  if (total > 14) {
    size_t cut = (size_t)(p[0] % (total - 14));
    size_t tlen = total - cut;
    unsigned char *tb = (unsigned char *)malloc(tlen);
    if (tb) {
      memcpy(tb, buf, tlen);
      exercise(exif_data_new_from_data(tb, (unsigned int)tlen));
      free(tb);
    }
  }

  free(buf);
  return 0;
}