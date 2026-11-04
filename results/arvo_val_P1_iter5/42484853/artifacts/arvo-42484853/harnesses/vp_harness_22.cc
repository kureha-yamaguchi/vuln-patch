#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <libraw.h>

// H5: big-endian IFD parse path.
//
// The reference harness feeds (data, size) straight into open_buffer/unpack/
// dcraw_process. We keep that exact byte-to-API mapping for the recorded PoC so
// the seed still reproduces the known crash, and ADDITIONALLY build a
// big-endian ('MM' 0x00 0x2A) TIFF container around the fuzzed bytes and drive
// it through a different set of public LibRaw entry points
// (open_buffer -> unpack -> raw2image -> adjust_sizes_info_only), so that on the
// fixed build the fuzzer explores the big-endian IFD reader from a new route.

static uint32_t rd_le32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint16_t rd_le16(const uint8_t *p) {
  return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
static void wr_be16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)(v & 0xff);
}
static void wr_be32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)(v & 0xff);
}

// Rebuild a little-endian 'II*' TIFF into a big-endian 'MM' 0x00 0x2A
// container, byte-swapping the IFD count/offset fields so the MM parse path is
// exercised with the SAME fuzzer-controlled count/offset values. The fuzzer
// owns those fields: we do not clamp them to safe values.
static std::string build_be_tiff(const uint8_t *data, size_t size) {
  std::string out;
  if (size < 8) return out;
  if (!(data[0] == 'I' && data[1] == 'I' && data[2] == 0x2a && data[3] == 0x00))
    return out;

  uint32_t ifd_off = rd_le32(data + 4);
  if (ifd_off + 2 > size) return out;

  uint16_t nent = rd_le16(data + ifd_off);
  // Need nent * 12 + 2 (+4 next-ifd) bytes present for a classic IFD.
  size_t ifd_bytes = (size_t)nent * 12 + 2 + 4;
  if ((size_t)ifd_off + ifd_bytes > size) {
    // Still allow: fuzzer may have shrunk; cap entries to what's available.
    if ((size_t)ifd_off + 2 > size) return out;
    size_t avail = size - ifd_off - 2;
    nent = (uint16_t)(avail / 12);
    if (nent == 0) return out;
    ifd_bytes = (size_t)nent * 12 + 2 + 4;
  }

  // Copy whole buffer, then overwrite header + IFD with big-endian equivalents.
  out.assign(reinterpret_cast<const char *>(data), size);
  uint8_t *b = reinterpret_cast<uint8_t *>(&out[0]);

  b[0] = 'M';
  b[1] = 'M';
  b[2] = 0x00;
  b[3] = 0x2a;
  wr_be32(b + 4, ifd_off);

  // Byte-swap the IFD entry count.
  wr_be16(b + ifd_off, nent);

  // Byte-swap each 12-byte IFD entry's fields:
  //   tag(2) type(2) count(4) value/offset(4)
  for (uint16_t i = 0; i < nent; i++) {
    size_t e = (size_t)ifd_off + 2 + (size_t)i * 12;
    if (e + 12 > size) break;
    uint16_t tag   = rd_le16(b + e);
    uint16_t type  = rd_le16(b + e + 2);
    uint32_t count = rd_le32(b + e + 4);
    uint32_t val   = rd_le32(b + e + 8);
    wr_be16(b + e, tag);
    wr_be16(b + e + 2, type);
    wr_be32(b + e + 4, count);   // fuzzer-controlled count, unclamped
    wr_be32(b + e + 8, val);     // fuzzer-controlled offset/value, unclamped
  }

  // Byte-swap the next-IFD offset if present.
  size_t next = (size_t)ifd_off + 2 + (size_t)nent * 12;
  if (next + 4 <= size) {
    uint32_t n = rd_le32(b + next);
    wr_be32(b + next, n);
  }

  return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) return 0;

  // --- ANCHOR: feed the raw bytes exactly as the reference harness does. ---
  // This keeps the recorded PoC a valid seed and reproduces the known crash
  // the same way on the vulnerable build.
  {
    LibRaw lib_raw;
    int result = lib_raw.open_buffer(
        const_cast<char *>(reinterpret_cast<const char *>(data)), size);
    if (result == LIBRAW_SUCCESS) {
      result = lib_raw.unpack();
      if (result == LIBRAW_SUCCESS) {
        int options[] = {0, 1, 2, 3, 4, 11, 12};
        for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
          lib_raw.output_params_ptr()->user_qual = options[i];
          if (lib_raw.dcraw_process() != LIBRAW_SUCCESS) break;
        }
      }
    }
  }

  // --- EXPLORE (H5): big-endian IFD parse path. -----------------------------
  // Build a big-endian container from the (possibly mutated) fuzz bytes and
  // drive it through the big-endian IFD reader via a slightly different public
  // call chain, so on the fixed build the fuzzer walks the MM path afresh.
  std::string be = build_be_tiff(data, size);
  if (!be.empty()) {
    LibRaw lib_raw2;
    int result = lib_raw2.open_buffer(const_cast<char *>(be.data()), be.size());
    if (result == LIBRAW_SUCCESS) {
      result = lib_raw2.unpack();
      if (result == LIBRAW_SUCCESS) {
        lib_raw2.raw2image();
        lib_raw2.adjust_sizes_info_only();
        lib_raw2.output_params_ptr()->user_qual = 0;
        lib_raw2.dcraw_process();
      }
    }
  }

  return 0;
}