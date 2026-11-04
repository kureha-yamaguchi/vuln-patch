#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

// Harness H6: drive a Pentax/Casio MakerNote (identified by
// exif_mnote_data_pentax_identify) through exif_data_new_from_data, then
// re-load the same maker note through the public exif_mnote_data_load()
// with a fuzz-chosen truncated buffer size, and run the Pentax value
// interpreter (mnote_pentax_entry_get_value via exif_mnote_data_get_value)
// on every surviving entry.

namespace {

struct Reader {
  const uint8_t *p;
  size_t n;
  size_t i;
  uint8_t u8() { return i < n ? p[i++] : 0; }
  uint16_t u16() { uint16_t a = u8(); return (uint16_t)((a << 8) | u8()); }
  uint32_t u32() { uint32_t a = u16(); return (a << 16) | u16(); }
};

static void put16(std::vector<uint8_t> &b, uint16_t v, bool mm) {
  if (mm) { b.push_back(v >> 8); b.push_back(v & 0xff); }
  else    { b.push_back(v & 0xff); b.push_back(v >> 8); }
}

static void put32(std::vector<uint8_t> &b, uint32_t v, bool mm) {
  if (mm) {
    b.push_back(v >> 24); b.push_back((v >> 16) & 0xff);
    b.push_back((v >> 8) & 0xff); b.push_back(v & 0xff);
  } else {
    b.push_back(v & 0xff); b.push_back((v >> 8) & 0xff);
    b.push_back((v >> 16) & 0xff); b.push_back(v >> 24);
  }
}

static void dump_mnote(ExifMnoteData *mn) {
  if (!mn) return;
  unsigned int num = exif_mnote_data_count(mn);
  for (unsigned int i = 0; i < num; ++i) {
    char buf[256];
    memset(buf, 0x41, sizeof(buf));
    const char *r = exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    if (r && !memchr(buf, 0, sizeof(buf))) {
      fprintf(stderr, "[oracle:pentax-unterminated] value %u not NUL-terminated\n", i);
      abort();
    }
    exif_mnote_data_get_name(mn, i);
    exif_mnote_data_get_title(mn, i);
    exif_mnote_data_get_description(mn, i);
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 18) return 0;
  Reader r{data, size, 0};

  uint8_t sel = r.u8();
  uint8_t ord = r.u8();
  uint16_t count = r.u16();
  uint16_t tag = r.u16();
  uint16_t fmt = r.u16();
  uint32_t comps = r.u32();
  uint32_t value = r.u32();
  uint16_t cut = r.u16();

  const uint8_t *tail = data + r.i;
  size_t tail_len = size - r.i;
  if (tail_len > 8192) tail_len = 8192;

  unsigned variant = sel % 4;
  bool outer_mm = (ord & 1) != 0;
  if (variant == 3) outer_mm = true;  // pentax v1: count 0x001b in MM order
  bool mn_mm = outer_mm;
  if (variant == 0) mn_mm = false;    // AOC\0II
  if (variant == 1) mn_mm = true;     // AOC\0MM

  // ---- Build MakerNote body ----
  std::vector<uint8_t> mn;
  switch (variant) {
    case 0: mn.insert(mn.end(), {'A', 'O', 'C', 0, 'I', 'I'}); put16(mn, count, mn_mm); break;
    case 1: mn.insert(mn.end(), {'A', 'O', 'C', 0, 'M', 'M'}); put16(mn, count, mn_mm); break;
    case 2: mn.insert(mn.end(), {'Q', 'V', 'C', 0, (uint8_t)(sel >> 2), (uint8_t)(ord >> 1)});
            put16(mn, count, mn_mm); break;
    default: mn.push_back(0x00); mn.push_back(0x1b); break;
  }
  // First entry: tag/format/components/value fully fuzz-controlled.
  put16(mn, tag, mn_mm);
  put16(mn, fmt, mn_mm);
  put32(mn, comps, mn_mm);
  put32(mn, value, mn_mm);
  mn.insert(mn.end(), tail, tail + tail_len);
  while (mn.size() < 8) mn.push_back(0);

  // ---- Build EXIF/TIFF container ----
  std::vector<uint8_t> full;
  full.insert(full.end(), {'E', 'x', 'i', 'f', 0, 0});
  if (outer_mm) { full.push_back('M'); full.push_back('M'); }
  else { full.push_back('I'); full.push_back('I'); }
  put16(full, 0x002a, outer_mm);
  put32(full, 8, outer_mm);
  // IFD0 at TIFF+8: one entry, ExifIfdPointer -> 26
  put16(full, 1, outer_mm);
  put16(full, 0x8769, outer_mm);
  put16(full, 4, outer_mm);
  put32(full, 1, outer_mm);
  put32(full, 26, outer_mm);
  put32(full, 0, outer_mm);
  // EXIF IFD at TIFF+26: MakerNote, UNDEFINED, mlen bytes at TIFF+44
  put16(full, 1, outer_mm);
  put16(full, 0x927c, outer_mm);
  put16(full, 7, outer_mm);
  put32(full, (uint32_t)mn.size(), outer_mm);
  put32(full, 44, outer_mm);
  put32(full, 0, outer_mm);
  full.insert(full.end(), mn.begin(), mn.end());

  // ---- Route 1: normal parse, Pentax identify + load + value interpretation ----
  ExifData *ed = exif_data_new_from_data(full.data(), (unsigned int)full.size());
  if (!ed) return 0;

  ExifMnoteData *md = exif_data_get_mnote_data(ed);
  if (md) {
    dump_mnote(md);

    // ---- Route 2: reload the same maker note via public exif_mnote_data_load
    // with a fuzz-chosen (truncated) buffer size; offset stays the one set
    // from the containing IFD, so per-entry bounds must be re-checked. ----
    unsigned int total = (unsigned int)full.size();
    unsigned int bsz = total - (cut % (total + 1));
    if (bsz > 0) {
      exif_mnote_data_load(md, full.data(), bsz);
      dump_mnote(md);
    }

    unsigned char *sb = NULL;
    unsigned int ss = 0;
    exif_mnote_data_save(md, &sb, &ss);
    free(sb);
  }

  exif_data_unref(ed);
  return 0;
}