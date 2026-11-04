#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstring>

/*
 * H3: drive exif_data_load_data's IFD0 / IFD1 chaining arithmetic.
 * The harness builds the 'Exif\0\0' + TIFF header itself and lets the
 * fuzzer own: byte order, IFD0 offset, IFD0 entry count n, the IFD1
 * offset long, and the total data size (including sizes > 0xfffe so the
 * ds clamp path is exercised). Mode bit 0 set => raw passthrough so the
 * recorded PoC / reference corpus remain valid seeds.
 */

static void dump_value(ExifEntry *entry, void *user_data) {
  (void)user_data;
  char buf[256];
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
  exif_content_foreach_entry(content, dump_value, user_data);
}

static void mnote_dump(ExifData *data) {
  ExifMnoteData *mn = exif_data_get_mnote_data(data);
  if (mn) {
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
      char buf[256];
      exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    }
  }
}

static inline uint32_t rd32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}
static inline uint16_t rd16(const uint8_t *p) {
  return (uint16_t)(p[0] | (p[1] << 8));
}

static void put16(uint8_t *p, uint16_t v, bool motorola) {
  if (motorola) { p[0] = v >> 8; p[1] = v & 0xff; }
  else { p[0] = v & 0xff; p[1] = v >> 8; }
}
static void put32(uint8_t *p, uint32_t v, bool motorola) {
  if (motorola) {
    p[0] = v >> 24; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
  } else {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = v >> 24;
  }
}

static void exercise(const unsigned char *buf, unsigned int len) {
  ExifData *ed = exif_data_new();
  if (!ed) return;
  exif_data_load_data(ed, buf, len);
  exif_data_foreach_content(ed, data_func, NULL);
  mnote_dump(ed);
  unsigned char *out = NULL;
  unsigned int osz = 0;
  exif_data_save_data(ed, &out, &osz);
  free(out);
  exif_data_fix(ed);
  exif_data_unref(ed);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return 0;

  /* Raw mode keeps seed compatibility with the reference harness. */
  if (data[0] & 1) {
    ExifData *image = exif_data_new_from_data(data + 1, (unsigned int)(size - 1));
    if (image) {
      exif_data_foreach_content(image, data_func, NULL);
      mnote_dump(image);
      exif_data_unref(image);
    }
    return 0;
  }

  /* control: mode(1) ifd0_off(4) n(2) ifd1_off(4) extra(4) */
  const size_t kCtl = 1 + 4 + 2 + 4 + 4;
  if (size < kCtl) return 0;
  const bool motorola = (data[0] & 2) != 0;
  const bool write_n = (data[0] & 4) == 0;
  const bool write_ifd1 = (data[0] & 8) == 0;
  uint32_t ifd0_off = rd32(data + 1);
  uint16_t n = rd16(data + 5);
  uint32_t ifd1_off = rd32(data + 7);
  uint32_t extra = rd32(data + 11) % 0x10100u; /* allows ds > 0xfffe */

  const uint8_t *payload = data + kCtl;
  size_t plen = size - kCtl;

  size_t total = 14 + plen + extra;
  if (total > 0x20000) total = 0x20000;
  uint8_t *buf = (uint8_t *)malloc(total);
  if (!buf) return 0;
  memset(buf, 0, total);

  memcpy(buf, "Exif\0\0", 6);
  if (motorola) { buf[6] = 'M'; buf[7] = 'M'; }
  else { buf[6] = 'I'; buf[7] = 'I'; }
  put16(buf + 8, 0x002a, motorola);
  put32(buf + 10, ifd0_off, motorola);

  size_t copy = plen;
  if (copy > total - 14) copy = total - 14;
  memcpy(buf + 14, payload, copy);

  /* TIFF-relative offsets: data begins at buf + 6. */
  uint64_t nPos = 6ull + ifd0_off;
  if (write_n && nPos + 2 <= total) {
    put16(buf + nPos, n, motorola);
    uint64_t lPos = nPos + 2 + 12ull * n;
    if (write_ifd1 && lPos + 4 <= total) {
      put32(buf + lPos, ifd1_off, motorola);
      /* Seed an IFD1 entry count from payload-controlled n if in range */
      uint64_t n1Pos = 6ull + ifd1_off;
      if (n1Pos + 2 <= total && plen >= 2) {
        put16(buf + n1Pos, rd16(payload), motorola);
      }
    }
  }

  exercise(buf, (unsigned int)total);

  /* Also hit the public wrapper with an exact-size, truncated view. */
  if (total > 14) {
    unsigned int tl = (unsigned int)(14 + (ifd0_off % (total - 14 + 1)));
    uint8_t *t = (uint8_t *)malloc(tl);
    if (t) {
      memcpy(t, buf, tl);
      ExifData *image = exif_data_new_from_data(t, tl);
      if (image) {
        exif_data_foreach_content(image, data_func, NULL);
        exif_data_unref(image);
      }
      free(t);
    }
  }

  free(buf);
  return 0;
}