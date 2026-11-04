#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

#include <cstring>
#include <vector>

// H2 probe: strip-offset / strip-bytecount handling in LibRaw's TIFF path.
// 1) Anchor: feed the raw input exactly as the reference harness does.
// 2) Explore: build a classic little-endian TIFF in the harness whose
//    StripOffsets / StripByteCounts count+value fields come straight from
//    the fuzz bytes (full 32-bit range), with the rest of the input appended
//    as the data area.

static const int kQuals[] = {0, 1, 2, 3, 4, 11, 12};
static const int kNumQuals = sizeof(kQuals) / sizeof(kQuals[0]);

static void run_buffer(const uint8_t *buf, size_t len, int qual_sel) {
  LibRaw *lr = new LibRaw();
  int r = lr->open_buffer(const_cast<char *>(reinterpret_cast<const char *>(buf)), len);
  if (r == LIBRAW_SUCCESS) {
    r = lr->unpack();
    if (r == LIBRAW_SUCCESS) {
      lr->output_params_ptr()->user_qual = kQuals[(unsigned)qual_sel % kNumQuals];
      lr->dcraw_process();
    }
  }
  delete lr;
}

static inline uint32_t rd32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}
static inline uint16_t rd16(const uint8_t *p) {
  return (uint16_t)(p[0] | (p[1] << 8));
}

static void put16(std::vector<uint8_t> &v, size_t at, uint16_t x) {
  v[at] = x & 0xff;
  v[at + 1] = x >> 8;
}
static void put32(std::vector<uint8_t> &v, size_t at, uint32_t x) {
  v[at] = x & 0xff;
  v[at + 1] = (x >> 8) & 0xff;
  v[at + 2] = (x >> 16) & 0xff;
  v[at + 3] = (x >> 24) & 0xff;
}

struct Entry {
  uint16_t tag, type;
  uint32_t count, value;
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) return 0;

  // ---- Anchor: same bytes-to-API mapping as the reference harness. ----
  run_buffer(data, size, size ? data[size - 1] : 0);

  // ---- Synthetic classic LE TIFF with fuzz-owned strip tags. ----
  const size_t kHdr = 32;
  if (size < kHdr) return 0;
  const uint8_t *p = data;

  uint16_t width = (rd16(p + 0) & 0x0fff) + 1;
  uint16_t height = (rd16(p + 2) & 0x0fff) + 1;
  uint16_t bps = rd16(p + 4);
  uint16_t compression = rd16(p + 6);
  uint16_t photometric = rd16(p + 8);
  uint16_t spp = rd16(p + 10);
  uint32_t rows_per_strip = rd32(p + 12);
  uint32_t so_count = rd32(p + 16);   // StripOffsets count (unclamped)
  uint32_t so_value = rd32(p + 20);   // StripOffsets value/offset (unclamped)
  uint32_t sbc_count = rd32(p + 24);  // StripByteCounts count (unclamped)
  uint32_t sbc_value = rd32(p + 28);  // StripByteCounts value/offset
  uint8_t flags = size > kHdr ? p[kHdr] : 0;
  const uint8_t *payload = data + kHdr + (size > kHdr ? 1 : 0);
  size_t payload_len = size - kHdr - (size > kHdr ? 1 : 0);

  static const char *kMakes[] = {"Kodak", "Leaf", "Phase One", "SONY",
                                 "NIKON", "Canon", "Hasselblad", "Generic"};
  const char *make = kMakes[flags & 7];
  const char *model = "Model";

  const int nEntries = 13;
  const size_t ifd_off = 8;
  const size_t ifd_size = 2 + nEntries * 12 + 4;
  size_t make_off = ifd_off + ifd_size;
  size_t make_len = strlen(make) + 1;
  size_t model_off = make_off + make_len;
  size_t model_len = strlen(model) + 1;
  size_t payload_off = (model_off + model_len + 3) & ~(size_t)3;

  // Optionally make offsets relative to the payload so the fuzzer can also
  // hit "plausible" layouts; otherwise they are absolute and fully raw.
  if (flags & 0x08) so_value += (uint32_t)payload_off;
  if (flags & 0x10) sbc_value += (uint32_t)payload_off;

  Entry e[nEntries] = {
      {256, 4, 1, width},
      {257, 4, 1, height},
      {258, 3, 1, bps},
      {259, 3, 1, compression},
      {262, 3, 1, photometric},
      {271, 2, (uint32_t)make_len, (uint32_t)make_off},
      {272, 2, (uint32_t)model_len, (uint32_t)model_off},
      {273, (uint16_t)((flags & 0x20) ? 3 : 4), so_count, so_value},
      {277, 3, 1, spp},
      {278, 4, 1, rows_per_strip},
      {279, (uint16_t)((flags & 0x40) ? 3 : 4), sbc_count, sbc_value},
      {284, 3, 1, 1},
      {0x14a, 4, 0, 0},  // SubIFDs placeholder w/ zero count
  };

  std::vector<uint8_t> tiff(payload_off + payload_len, 0);
  tiff[0] = 'I';
  tiff[1] = 'I';
  put16(tiff, 2, 42);
  put32(tiff, 4, (uint32_t)ifd_off);
  put16(tiff, ifd_off, nEntries);
  for (int i = 0; i < nEntries; i++) {
    size_t at = ifd_off + 2 + i * 12;
    put16(tiff, at, e[i].tag);
    put16(tiff, at + 2, e[i].type);
    put32(tiff, at + 4, e[i].count);
    if (e[i].type == 3 && e[i].count == 1)
      put16(tiff, at + 8, (uint16_t)e[i].value);
    else
      put32(tiff, at + 8, e[i].value);
  }
  put32(tiff, ifd_off + 2 + nEntries * 12, 0);
  memcpy(&tiff[make_off], make, make_len);
  memcpy(&tiff[model_off], model, model_len);
  if (payload_len) memcpy(&tiff[payload_off], payload, payload_len);

  run_buffer(tiff.data(), tiff.size(), flags >> 5);
  return 0;
}