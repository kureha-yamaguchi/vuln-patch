#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

/* ---------- byte helpers ---------- */
static void put16(unsigned char *p, uint32_t v, bool mm) {
  if (mm) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
  else    { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
}
static void put32(unsigned char *p, uint32_t v, bool mm) {
  if (mm) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
  else    { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
}

/* Enumerate maker-note values, both with a big buffer and a small one. */
static void mnote_walk(ExifData *ed, unsigned int small_len) {
  ExifMnoteData *mn = exif_data_get_mnote_data(ed);
  if (!mn) return;
  exif_mnote_data_ref(mn);
  unsigned int num = exif_mnote_data_count(mn);
  for (unsigned int i = 0; i < num; ++i) {
    char buf[1024];
    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    char sbuf[80];
    if (small_len > sizeof(sbuf)) small_len = sizeof(sbuf);
    exif_mnote_data_get_value(mn, i, sbuf, small_len);
  }
  /* Serialise the maker note on its own (sibling API, not via exif_data_save_data). */
  unsigned char *out = NULL;
  unsigned int out_sz = 0;
  exif_mnote_data_save(mn, &out, &out_sz);
  if (out) free(out);
  exif_mnote_data_unref(mn);
}

static void mnote_dump_plain(ExifData *data) {
  ExifMnoteData *mn = exif_data_get_mnote_data(data);
  if (mn) {
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
      char buf[1024];
      exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    }
  }
}

/* Build an EXIF blob whose MakerNote is a Canon MakerNote shaped by fuzz bytes. */
static void canon_route(const uint8_t *data, size_t size) {
  if (size < 4) return;
  const uint8_t flags = data[0];
  const bool mm = flags & 1;
  const unsigned int nent = (data[1] % 8) + 1;
  size_t pos = 2;

  const uint32_t mnote_start = 62;               /* relative to TIFF header */
  const uint32_t mhdr = 2 + 12 * nent + 4;

  /* entries */
  std::vector<unsigned char> ents(12 * nent, 0);
  std::vector<uint8_t> raw(12 * nent, 0);
  for (unsigned int i = 0; i < 12 * nent && pos < size; ++i) raw[i] = data[pos++];

  size_t tail = size - pos;
  if (tail > 4096) tail = 4096;
  const uint8_t *tailp = data + pos;

  static const uint16_t tags[7] = {0x0001, 0x0004, 0x000f, 0x00a0,
                                   0x0002, 0x0005, 0x0001};
  for (unsigned int i = 0; i < nent; ++i) {
    const uint8_t *e = &raw[12 * i];
    unsigned char *o = &ents[12 * i];
    uint16_t tag = (e[0] % 8 == 7) ? (uint16_t)(e[1] | (e[2] << 8)) : tags[e[0] % 7];
    uint16_t fmt = (e[3] & 0x80) ? (uint16_t)(e[3] & 0x0f) : (uint16_t)EXIF_FORMAT_SHORT;
    uint32_t comps = (uint32_t)e[4] | ((uint32_t)e[5] << 8) |
                     ((uint32_t)e[6] << 16) | ((uint32_t)e[7] << 24);
    uint32_t val;
    if (e[8] & 1) {
      val = (uint32_t)e[8] | ((uint32_t)e[9] << 8) | ((uint32_t)e[10] << 16) |
            ((uint32_t)e[11] << 24);
    } else {
      uint32_t delta = (uint32_t)(e[9] | (e[10] << 8)) % (uint32_t)(tail + 1);
      val = mnote_start + mhdr + delta;
    }
    put16(o + 0, tag, mm);
    put16(o + 2, fmt, mm);
    put32(o + 4, comps, mm);
    put32(o + 8, val, mm);
  }

  const uint32_t mnote_len = mhdr + (uint32_t)tail;
  std::vector<unsigned char> blob(6 + mnote_start + mnote_len, 0);
  unsigned char *b = blob.data();
  memcpy(b, "Exif\0\0", 6);
  unsigned char *t = b + 6;
  if (mm) { t[0] = 'M'; t[1] = 'M'; } else { t[0] = 'I'; t[1] = 'I'; }
  put16(t + 2, 0x2a, mm);
  put32(t + 4, 8, mm);
  /* IFD0 @8: Make + ExifIfdPointer */
  put16(t + 8, 2, mm);
  put16(t + 10, 0x010f, mm); put16(t + 12, EXIF_FORMAT_ASCII, mm);
  put32(t + 14, 6, mm);      put32(t + 18, 38, mm);
  put16(t + 22, 0x8769, mm); put16(t + 24, EXIF_FORMAT_LONG, mm);
  put32(t + 26, 1, mm);      put32(t + 30, 44, mm);
  put32(t + 34, 0, mm);
  memcpy(t + 38, "Canon\0", 6);
  /* EXIF IFD @44: MakerNote */
  put16(t + 44, 1, mm);
  put16(t + 46, 0x927c, mm); put16(t + 48, EXIF_FORMAT_UNDEFINED, mm);
  put32(t + 50, mnote_len, mm); put32(t + 54, mnote_start, mm);
  put32(t + 58, 0, mm);
  /* MakerNote @62 */
  unsigned char *m = t + mnote_start;
  put16(m, (uint16_t)nent, mm);
  memcpy(m + 2, ents.data(), ents.size());
  put32(m + 2 + 12 * nent, 0, mm);
  if (tail) memcpy(m + mhdr, tailp, tail);

  ExifMem *mem = exif_mem_new_default();
  if (!mem) return;
  ExifData *ed = exif_data_new_mem(mem);
  exif_mem_unref(mem);
  if (!ed) return;
  exif_data_load_data(ed, blob.data(), (unsigned int)blob.size());
  mnote_walk(ed, 1 + ((flags >> 1) % 64));
  exif_data_unref(ed);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* New route first: Canon MakerNote value extraction. */
  canon_route(data, size);

  /* Anchor: same bytes-to-API mapping as the reference harness. */
  ExifData *image = exif_data_new_from_data(data, size);
  if (image) {
    mnote_dump_plain(image);
    exif_data_unref(image);
  }
  return 0;
}