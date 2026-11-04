#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

// Route for H4: build an Exif container whose Exif-IFD MakerNote is
// identified as Olympus/Sanyo/Epson/Nikon, splice the fuzz bytes into the
// makernote body (version bytes, count, entries and offsets), then load it
// through exif_data_new() + options + exif_data_load_data().
// The parsed makernote is then exercised through the mnote accessors and
// exif_data_set_byte_order(), which re-encodes every entry with
// exif_array_set_byte_order(). Afterwards the raw input goes through the
// reference mapping exif_data_new_from_data(data, size).

static void put16(std::vector<uint8_t> &v, size_t at, uint16_t x, bool mm) {
  if (mm) { v[at] = (uint8_t)(x >> 8); v[at + 1] = (uint8_t)x; }
  else    { v[at] = (uint8_t)x; v[at + 1] = (uint8_t)(x >> 8); }
}
static void put32(std::vector<uint8_t> &v, size_t at, uint32_t x, bool mm) {
  if (mm) {
    v[at] = (uint8_t)(x >> 24); v[at + 1] = (uint8_t)(x >> 16);
    v[at + 2] = (uint8_t)(x >> 8); v[at + 3] = (uint8_t)x;
  } else {
    v[at] = (uint8_t)x; v[at + 1] = (uint8_t)(x >> 8);
    v[at + 2] = (uint8_t)(x >> 16); v[at + 3] = (uint8_t)(x >> 24);
  }
}

static void mnote_walk(ExifData *ed) {
  ExifMnoteData *mn = exif_data_get_mnote_data(ed);
  if (!mn) return;
  unsigned int num = exif_mnote_data_count(mn);
  char buf[1024];
  for (unsigned int i = 0; i < num; ++i) {
    (void)exif_mnote_data_get_id(mn, i);
    (void)exif_mnote_data_get_name(mn, i);
    (void)exif_mnote_data_get_title(mn, i);
    (void)exif_mnote_data_get_description(mn, i);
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

static const struct { const char *magic; size_t len; } kHeaders[] = {
  {"OLYMP\0", 6},
  {"OLYMPUS\0", 8},
  {"SANYO\0", 6},
  {"EPSON\0", 6},
  {"Nikon\0\x01", 7},
  {"Nikon\0\x02", 7},
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size >= 3) {
    uint8_t sel = data[0];
    uint8_t gap = data[1];
    uint8_t opts = data[2];
    const uint8_t *body = data + 3;
    size_t blen = size - 3;
    if (blen > 16384) blen = 16384;

    bool mm = (sel & 0x08) != 0;
    const auto &hdr = kHeaders[sel % (sizeof(kHeaders) / sizeof(kHeaders[0]))];

    size_t mn_off = 44 + gap;            // relative to TIFF header
    size_t mn_len = hdr.len + blen;
    std::vector<uint8_t> c(6 + mn_off + mn_len, 0);
    memcpy(&c[0], "Exif\0\0", 6);
    size_t t = 6;
    c[t] = mm ? 'M' : 'I'; c[t + 1] = mm ? 'M' : 'I';
    put16(c, t + 2, 0x002a, mm);
    put32(c, t + 4, 8, mm);
    // IFD0: one entry -> Exif IFD pointer
    put16(c, t + 8, 1, mm);
    put16(c, t + 10, 0x8769, mm);
    put16(c, t + 12, 4, mm);
    put32(c, t + 14, 1, mm);
    put32(c, t + 18, 26, mm);
    put32(c, t + 22, 0, mm);
    // Exif IFD: one entry -> MakerNote
    put16(c, t + 26, 1, mm);
    put16(c, t + 28, 0x927c, mm);
    put16(c, t + 30, 7, mm);
    put32(c, t + 32, (uint32_t)mn_len, mm);
    put32(c, t + 36, (uint32_t)mn_off, mm);
    put32(c, t + 40, 0, mm);
    memcpy(&c[t + mn_off], hdr.magic, hdr.len);
    if (blen) memcpy(&c[t + mn_off + hdr.len], body, blen);

    ExifData *ed = exif_data_new();
    if (ed) {
      if (opts & 1) exif_data_unset_option(ed, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
      if (opts & 2) exif_data_unset_option(ed, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
      if (opts & 4) exif_data_set_option(ed, EXIF_DATA_OPTION_DONT_CHANGE_MAKER_NOTE);
      exif_data_load_data(ed, c.data(), (unsigned int)c.size());
      mnote_walk(ed);
      // Re-encode all entries (and makernote entries) in the other byte order.
      exif_data_set_byte_order(ed, mm ? EXIF_BYTE_ORDER_INTEL : EXIF_BYTE_ORDER_MOTOROLA);
      mnote_walk(ed);
      exif_data_foreach_content(ed, data_func, NULL);
      unsigned char *out = NULL;
      unsigned int osz = 0;
      exif_data_save_data(ed, &out, &osz);
      if (out) {
        // Reload what we saved: exercises the olympus loader again on
        // library-produced offsets.
        ExifData *ed2 = exif_data_new();
        if (ed2) {
          exif_data_load_data(ed2, out, osz);
          mnote_walk(ed2);
          exif_data_unref(ed2);
        }
        free(out);
      }
      exif_data_unref(ed);
    }
  }

  // Anchor: the reference harness's byte mapping.
  ExifData *image = exif_data_new_from_data(data, size);
  if (image) {
    mnote_walk(image);
    exif_data_foreach_content(image, data_func, NULL);
    exif_data_unref(image);
  }
  return 0;
}