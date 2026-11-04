#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

// H5: Olympus/Nikon MakerNote value-interpretation path.
// The harness builds a full EXIF container whose EXIF IFD carries a
// MakerNote accepted by exif_mnote_data_olympus_identify (either the
// "OLYMP\0\x01\0" Olympus v1 dialect or the "Nikon\0\x02..." Nikon v2
// dialect). The first MakerNote entry is built from fuzz bytes so that its
// tag can be steered onto the Nikon ISO / ISO2 / FIRMWARE cases of
// mnote_olympus_entry_get_value, while format, component count and the
// value word are owned entirely by the fuzzer. The remaining fuzz bytes
// become further entries and the out-of-line data area.

static inline void put16(std::vector<uint8_t> &v, size_t at, uint16_t x, bool mm) {
  if (mm) { v[at] = (uint8_t)(x >> 8); v[at + 1] = (uint8_t)x; }
  else    { v[at] = (uint8_t)x; v[at + 1] = (uint8_t)(x >> 8); }
}
static inline void put32(std::vector<uint8_t> &v, size_t at, uint32_t x, bool mm) {
  if (mm) {
    v[at] = (uint8_t)(x >> 24); v[at + 1] = (uint8_t)(x >> 16);
    v[at + 2] = (uint8_t)(x >> 8); v[at + 3] = (uint8_t)x;
  } else {
    v[at] = (uint8_t)x; v[at + 1] = (uint8_t)(x >> 8);
    v[at + 2] = (uint8_t)(x >> 16); v[at + 3] = (uint8_t)(x >> 24);
  }
}
static inline uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t rd32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void drive_value(ExifMnoteData *md, unsigned int i, unsigned int maxlen) {
  char buf[1024];
  if (maxlen < 1) maxlen = 1;
  if (maxlen > sizeof(buf)) maxlen = sizeof(buf);
  char *r = exif_mnote_data_get_value(md, i, buf, maxlen);
  if (r) {
    if (!memchr(buf, 0, maxlen)) {
      fprintf(stderr, "[oracle:mnote-value-unterminated] entry %u value not NUL-terminated within %u bytes\n",
              i, maxlen);
      std::abort();
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 14) return 0;

  const uint8_t flags = data[0];
  const bool mm = (flags & 1) != 0;
  const bool nikon = (flags & 2) != 0;
  uint16_t tag;
  switch ((flags >> 2) & 3) {
    case 0: tag = 0x0002; break;          // Nikon ISO
    case 1: tag = 0x0013; break;          // Nikon ISO2
    case 2: tag = 0x0001; break;          // Nikon FIRMWARE
    default: tag = rd16(data + 1); break; // arbitrary
  }
  uint16_t format = rd16(data + 3);
  if (flags & 0x10) format = 3; // EXIF_FORMAT_SHORT, bias toward the ISO checks
  const uint32_t components = rd32(data + 5);
  const uint32_t value = rd32(data + 9);
  const uint8_t extra = data[13];
  const uint8_t *rest = data + 14;
  size_t rest_len = size - 14;
  if (rest_len > 60000) rest_len = 60000;

  // ---- Build MakerNote ----
  std::vector<uint8_t> mn;
  size_t ifd_at;
  if (nikon) {
    static const uint8_t hdr[10] = {'N', 'i', 'k', 'o', 'n', 0, 0x02, 0x10, 0x00, 0x00};
    mn.assign(hdr, hdr + 10);
    mn.resize(18);
    mn[10] = mm ? 'M' : 'I';
    mn[11] = mm ? 'M' : 'I';
    put16(mn, 12, 0x002a, mm);
    put32(mn, 14, 8, mm);
    ifd_at = 18;
  } else {
    static const uint8_t hdr[8] = {'O', 'L', 'Y', 'M', 'P', 0, 0x01, 0x00};
    mn.assign(hdr, hdr + 8);
    ifd_at = 8;
  }
  mn.resize(ifd_at + 2 + 12);
  put16(mn, ifd_at, (uint16_t)(1 + extra), mm);
  put16(mn, ifd_at + 2, tag, mm);
  put16(mn, ifd_at + 4, format, mm);
  put32(mn, ifd_at + 6, components, mm);
  // value word: raw fuzz bytes in file order
  mn[ifd_at + 10] = data[9];
  mn[ifd_at + 11] = data[10];
  mn[ifd_at + 12] = data[11];
  mn[ifd_at + 13] = data[12];
  (void)value;
  mn.insert(mn.end(), rest, rest + rest_len);
  mn.insert(mn.end(), 4, 0);

  // ---- Build EXIF container ----
  const uint32_t mnlen = (uint32_t)mn.size();
  std::vector<uint8_t> ex(6 + 44, 0);
  memcpy(ex.data(), "Exif\0\0", 6);
  const size_t T = 6;
  ex[T + 0] = mm ? 'M' : 'I';
  ex[T + 1] = mm ? 'M' : 'I';
  put16(ex, T + 2, 0x002a, mm);
  put32(ex, T + 4, 8, mm);
  // IFD0 at 8: one entry -> ExifIfdPointer
  put16(ex, T + 8, 1, mm);
  put16(ex, T + 10, 0x8769, mm);
  put16(ex, T + 12, 4, mm);
  put32(ex, T + 14, 1, mm);
  put32(ex, T + 18, 26, mm);
  put32(ex, T + 22, 0, mm);
  // EXIF IFD at 26: one entry -> MakerNote
  put16(ex, T + 26, 1, mm);
  put16(ex, T + 28, 0x927c, mm);
  put16(ex, T + 30, 7, mm);
  put32(ex, T + 32, mnlen, mm);
  put32(ex, T + 36, 44, mm);
  put32(ex, T + 40, 0, mm);
  ex.insert(ex.end(), mn.begin(), mn.end());

  // ---- Load through a custom-memory ExifData ----
  ExifMem *mem = exif_mem_new_default();
  if (!mem) return 0;
  ExifData *ed = exif_data_new_mem(mem);
  exif_mem_unref(mem);
  if (!ed) return 0;

  exif_data_load_data(ed, ex.data(), (unsigned int)ex.size());

  ExifMnoteData *md = exif_data_get_mnote_data(ed);
  if (md) {
    int num = exif_mnote_data_count(md);
    if (num > 512) num = 512;
    const unsigned int small = 1 + (unsigned int)(flags >> 5) * 8;
    for (int i = 0; i < num; ++i) {
      (void)exif_mnote_data_get_id(md, (unsigned int)i);
      (void)exif_mnote_data_get_name(md, (unsigned int)i);
      (void)exif_mnote_data_get_title(md, (unsigned int)i);
      (void)exif_mnote_data_get_description(md, (unsigned int)i);
      drive_value(md, (unsigned int)i, 1024);
      drive_value(md, (unsigned int)i, small);
    }
  }

  exif_data_unref(ed);
  return 0;
}