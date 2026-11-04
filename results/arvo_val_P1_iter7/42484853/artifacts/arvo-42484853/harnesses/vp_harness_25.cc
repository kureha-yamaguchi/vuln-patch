#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <libraw.h>

// Build a BigTIFF (II, magic 43, 8-byte offsets) container, splicing fuzz bytes
// into the 64-bit count/value fields so the BigTIFF directory parser (H3) sees
// unchecked count/offset values carved directly from the fuzz input.
static std::string build_bigtiff(const uint8_t *data, size_t size) {
  std::string buf;
  buf.reserve(size + 64);

  // --- BigTIFF header (16 bytes) ---
  buf.push_back('I'); buf.push_back('I');          // little-endian
  buf.push_back(0x2B); buf.push_back(0x00);          // magic 43 (BigTIFF)
  buf.push_back(0x08); buf.push_back(0x00);          // offset byte-size = 8
  buf.push_back(0x00); buf.push_back(0x00);          // reserved (must be 0)

  // 64-bit offset to first IFD = 16 (right after header)
  uint64_t ifd_off = 16;
  for (int i = 0; i < 8; i++) buf.push_back((char)((ifd_off >> (8 * i)) & 0xFF));

  // --- IFD at offset 16 ---
  // Carve the entry count and the per-entry count/value fields from fuzz bytes.
  // 8-byte entry count (little endian), then one 20-byte entry.
  uint64_t nentries = 1;
  if (size >= 8) {
    // Let the fuzzer own the number of entries (bounded so we still emit a buffer).
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= ((uint64_t)data[i]) << (8 * i);
    nentries = (v % 4) + 1;
  }
  for (int i = 0; i < 8; i++) buf.push_back((char)((nentries >> (8 * i)) & 0xFF));

  for (uint64_t e = 0; e < nentries; e++) {
    // tag (2) + type (2) + count (8) + value/offset (8) = 20 bytes
    uint16_t tag  = 0x0100; // ImageWidth-like default
    uint16_t type = 4;      // LONG
    uint64_t count = 0;
    uint64_t valoff = 0;

    size_t base = 8 + e * 16; // pull entropy from distinct slices of fuzz input
    if (base + 1 < size) {
      tag = (uint16_t)(data[base] | (data[base + 1] << 8));
    }
    if (base + 3 < size) {
      type = (uint16_t)(data[base + 2] | (data[base + 3] << 8));
      type = (type % 13) + 1; // keep within defined TIFF type range
    }
    // 8-byte count carved straight from fuzz bytes — NOT clamped.
    for (int i = 0; i < 8; i++) {
      size_t idx = base + 4 + i;
      if (idx < size) count |= ((uint64_t)data[idx]) << (8 * i);
    }
    // 8-byte value/offset carved straight from fuzz bytes — NOT clamped.
    for (int i = 0; i < 8; i++) {
      size_t idx = base + 12 + i;
      if (idx < size) valoff |= ((uint64_t)data[idx]) << (8 * i);
    }

    buf.push_back((char)(tag & 0xFF));
    buf.push_back((char)((tag >> 8) & 0xFF));
    buf.push_back((char)(type & 0xFF));
    buf.push_back((char)((type >> 8) & 0xFF));
    for (int i = 0; i < 8; i++) buf.push_back((char)((count  >> (8 * i)) & 0xFF));
    for (int i = 0; i < 8; i++) buf.push_back((char)((valoff >> (8 * i)) & 0xFF));
  }

  // 8-byte "next IFD" offset = 0 (terminate)
  for (int i = 0; i < 8; i++) buf.push_back((char)0);

  // Append the raw fuzz payload so offsets carved above can point into real data.
  buf.append(reinterpret_cast<const char *>(data), size);

  return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  // ---------------------------------------------------------------------------
  // ANCHOR: feed the recorded PoC bytes to the real API exactly as the
  // reference harness does. This is the path that reproduces the known crash on
  // the vulnerable build; it must run first and be byte-for-byte identical.
  // ---------------------------------------------------------------------------
  {
    LibRaw lib_raw;
    int result = lib_raw.open_buffer(
        const_cast<char *>(reinterpret_cast<const char *>(data)), size);
    if (result == LIBRAW_SUCCESS) {
      result = lib_raw.unpack();
      if (result == LIBRAW_SUCCESS) {
        lib_raw.output_params_ptr()->user_qual = 0; // Linear
        lib_raw.dcraw_process();
      }
    }
    // lib_raw destructor frees what it owns.
  }

  // ---------------------------------------------------------------------------
  // EXPLORE (H3): drive the SAME fuzz bytes through a BigTIFF container so the
  // 64-bit directory parser is exercised with unchecked count/offset fields.
  // On the fixed build (where the primary crash is gone) the fuzzer explores
  // this new dialect route from here.
  // ---------------------------------------------------------------------------
  {
    std::string bt = build_bigtiff(data, size);
    LibRaw lib_raw2;
    int result = lib_raw2.open_buffer(
        const_cast<char *>(bt.data()), bt.size());
    if (result == LIBRAW_SUCCESS) {
      result = lib_raw2.unpack();
      if (result == LIBRAW_SUCCESS) {
        lib_raw2.output_params_ptr()->user_qual = 0;
        lib_raw2.dcraw_process();
      }
    }
  }

  return 0;
}