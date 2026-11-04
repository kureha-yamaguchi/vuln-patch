#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstdio>
#include <cstring>

// H7: interpret_maker_note dispatcher. Build an Exif/TIFF container with a
// Make tag and a MakerNote (0x927c) whose leading bytes steer identify()
// among Olympus/Nikon/Sanyo/Epson/Canon/Fuji/Pentax/Casio/Apple. The
// MakerNote sits at the very end of an exactly-sized heap buffer, so any
// vendor loader that trusts offsets/counts runs off the end. Afterwards the
// selected ExifMnoteData is saved and then re-loaded through the public
// exif_mnote_data_load() with an exactly-sized, fuzz-truncated buffer.

struct Vendor {
  const char *make;
  const char *prefix;
  size_t prefix_len;
  bool order_in_prefix;  // last 2 bytes of prefix are "II"/"MM"
};

static const Vendor kVendors[] = {
    {"OLYMPUS", "OLYMP\0\x01\0", 8, false},
    {"OLYMPUS", "OLYMPUS\0II\x03\0", 12, false},
    {"NIKON", "Nikon\0\x02\x10\0\0", 10, false},
    {"NIKON", "Nikon\0\x01\0", 8, false},
    {"SANYO", "SANYO\0\x01\0", 8, false},
    {"EPSON", "EPSON\0\x01\0", 8, false},
    {"Canon", "", 0, false},
    {"FUJIFILM", "FUJIFILM\x0c\0\0\0", 12, false},
    {"PENTAX", "AOC\0II", 6, true},
    {"CASIO", "QVC\0\0\0", 6, false},
    {"PENTAX", "\0\x1b", 2, false},
    {"Apple", "Apple iOS\0\0\x01MM", 14, true},
};
static const size_t kNumVendors = sizeof(kVendors) / sizeof(kVendors[0]);

static void put16(unsigned char *p, uint16_t v, bool mm) {
  if (mm) { p[0] = v >> 8; p[1] = v & 0xff; }
  else { p[0] = v & 0xff; p[1] = v >> 8; }
}
static void put32(unsigned char *p, uint32_t v, bool mm) {
  if (mm) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }
  else { p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24; }
}
static void put_entry(unsigned char *p, uint16_t tag, uint16_t fmt,
                      uint32_t cnt, uint32_t val, bool mm) {
  put16(p, tag, mm);
  put16(p + 2, fmt, mm);
  put32(p + 4, cnt, mm);
  put32(p + 8, val, mm);
}

static void mnote_walk(ExifMnoteData *mn) {
  int num = exif_mnote_data_count(mn);
  for (int i = 0; i < num; ++i) {
    char buf[1024];
    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 6) return 0;

  unsigned char *img = NULL;
  size_t img_len = 0;
  uint8_t flags = 0;
  uint16_t trunc_sel = 0xffff;

  bool raw = (!memcmp(data, "Exif\0\0", 6)) ||
             (data[0] == 0xff && data[1] == 0xd8);
  if (raw) {
    // Keep the reference mapping so recorded PoCs remain valid seeds.
    img_len = size;
    img = (unsigned char *)malloc(img_len);
    if (!img) return 0;
    memcpy(img, data, size);
    flags = data[size - 1];
    trunc_sel = (uint16_t)((data[size / 2] << 8) | data[size - 2]);
  } else {
    const Vendor &v = kVendors[data[0] % kNumVendors];
    flags = data[1];
    uint16_t declared = (uint16_t)((data[2] << 8) | data[3]);
    trunc_sel = (uint16_t)((data[4] << 8) | data[5]);
    const uint8_t *payload = data + 6;
    size_t plen = size - 6;
    if (plen > 8192) plen = 8192;

    bool mm = flags & 1;
    size_t make_len = strlen(v.make) + 1;
    size_t make_pad = (make_len + 1) & ~(size_t)1;

    const uint32_t ifd0 = 8;
    const uint32_t make_off = ifd0 + 2 + 2 * 12 + 4;          // 38
    const uint32_t exif_off = make_off + (uint32_t)make_pad;
    const uint32_t mn_off = exif_off + 2 + 12 + 4;
    size_t mn_len = v.prefix_len + plen;

    img_len = 6 + mn_off + mn_len;
    img = (unsigned char *)malloc(img_len);
    if (!img) return 0;
    memset(img, 0, img_len);
    memcpy(img, "Exif\0\0", 6);
    unsigned char *t = img + 6;
    t[0] = t[1] = mm ? 'M' : 'I';
    put16(t + 2, 0x2a, mm);
    put32(t + 4, ifd0, mm);

    put16(t + ifd0, 2, mm);
    put_entry(t + ifd0 + 2, 0x010f, 2 /*ASCII*/, (uint32_t)make_len, make_off, mm);
    put_entry(t + ifd0 + 14, 0x8769, 4 /*LONG*/, 1, exif_off, mm);
    put32(t + ifd0 + 26, 0, mm);
    memcpy(t + make_off, v.make, make_len);

    uint32_t count = (flags & 2) ? (uint32_t)declared : (uint32_t)mn_len;
    put16(t + exif_off, 1, mm);
    put_entry(t + exif_off + 2, 0x927c, 7 /*UNDEFINED*/, count, mn_off, mm);
    put32(t + exif_off + 14, 0, mm);

    unsigned char *mn = t + mn_off;
    memcpy(mn, v.prefix, v.prefix_len);
    if (v.order_in_prefix && v.prefix_len >= 2) {
      bool mmn = flags & 4;
      mn[v.prefix_len - 2] = mn[v.prefix_len - 1] = mmn ? 'M' : 'I';
    }
    if (plen) memcpy(mn + v.prefix_len, payload, plen);
  }

  // Anchored call: exif_data_load_data -> interpret_maker_note -> vendor load.
  ExifData *image = exif_data_new_from_data(img, (unsigned int)img_len);
  if (image) {
    exif_data_set_data_type(image,
        (ExifDataType)((flags >> 4) % (EXIF_DATA_TYPE_COUNT + 1)));
    (void)exif_data_get_data_type(image);

    ExifMnoteData *md = exif_data_get_mnote_data(image);
    if (md) {
      mnote_walk(md);

      unsigned char *sbuf = NULL;
      unsigned int ssz = 0;
      exif_mnote_data_save(md, &sbuf, &ssz);
      if (sbuf) free(sbuf);

      // Re-drive the dispatcher's (d, ds) contract directly: same bytes,
      // exactly-sized heap buffer with a fuzz-chosen length.
      size_t tl = img_len;
      if (trunc_sel != 0xffff) tl = (size_t)trunc_sel % (img_len + 1);
      if (tl > 0) {
        unsigned char *cp = (unsigned char *)malloc(tl);
        if (cp) {
          memcpy(cp, img, tl);
          exif_mnote_data_load(md, cp, (unsigned int)tl);
          free(cp);
          mnote_walk(md);
        }
      }
    }
    exif_data_fix(image);
    exif_data_unref(image);
  }
  free(img);
  return 0;
}