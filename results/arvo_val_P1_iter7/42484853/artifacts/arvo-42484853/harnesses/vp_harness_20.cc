#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

// H3: BigTIFF directory reader (version 43 branch).
//
// Root cause: the TIFF reader (used by LibRaw for DNG / TIFF-based raw
// containers) trusts count/offset fields in an IFD entry without validating
// that the referenced data stays inside the mapped file buffer.  The BigTIFF
// branch (II/MM + magic 43, 8-byte offsets, 8-byte counts) uses a separate
// 64-bit directory parser that repeats the same trust-the-count assumption.
//
// Strategy: feed the raw fuzz bytes to the exact same API the reference
// harness uses (open_buffer -> unpack -> dcraw_process), preserving the PoC
// byte-to-API mapping so the seed still reaches the anchored crash site.  In
// addition, synthesize a BigTIFF container from the same fuzz bytes and drive
// it through the identical API so the 64-bit directory parser is exercised on
// the fixed build, where the original crash is gone.

static void init_once() {
  static bool done = false;
  if (!done) {
    done = true;
  }
}

// Build a BigTIFF container, splicing fuzz-controlled bytes into the count /
// value-offset fields that matter.  The fuzzer owns the 64-bit count and
// value/offset fields explicitly (not clamped to safe values).
static std::string build_bigtiff(const uint8_t *data, size_t size) {
  std::string buf;

  auto put16 = [&](uint16_t v) {
    buf.push_back((char)(v & 0xff));
    buf.push_back((char)((v >> 8) & 0xff));
  };
  auto put32 = [&](uint32_t v) {
    for (int i = 0; i < 4; i++) buf.push_back((char)((v >> (8 * i)) & 0xff));
  };
  auto put64 = [&](uint64_t v) {
    for (int i = 0; i < 8; i++) buf.push_back((char)((v >> (8 * i)) & 0xff));
  };

  // BigTIFF header (little-endian):
  //   "II" 0x002B offset-byte-size(=8) 0x0000 first-IFD-offset(8 bytes)
  buf.push_back('I');
  buf.push_back('I');
  put16(43);          // BigTIFF magic
  put16(8);           // bytesize of offsets
  put16(0);           // constant 0
  put64(16);          // first IFD at offset 16

  // --- IFD at offset 16 ---
  // uint64 entry count, then entries, then uint64 next-IFD offset.
  //
  // Carve controlling fields from the fuzz bytes: entry count, tag, type,
  // value-count (64-bit) and value/offset (64-bit).  Give libFuzzer the whole
  // range by reading them straight out of the input.
  auto rd = [&](size_t off, size_t n) -> uint64_t {
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++) {
      uint8_t b = (off + i < size) ? data[off + i] : 0;
      v |= (uint64_t)b << (8 * i);
    }
    return v;
  };

  uint64_t nentries = (rd(0, 2) % 8) + 1;   // 1..8 entries
  put64(nentries);

  for (uint64_t e = 0; e < nentries; e++) {
    size_t base = 2 + (size_t)e * 10;
    uint16_t tag   = (uint16_t)rd(base + 0, 2);
    uint16_t type  = (uint16_t)rd(base + 2, 2);
    // Value count is fuzzer-controlled 64-bit -- intentionally unbounded.
    uint64_t count = rd(base + 4, 6);        // use 6 input bytes
    // Mix in more entropy so it can be huge.
    count ^= (uint64_t)rd(base + 4, 2) << 32;
    // Value/offset field: fuzzer picks an offset into or beyond the buffer.
    uint64_t voff  = rd(base + 2, 8);

    put16(tag);
    put16(type);
    put64(count);
    put64(voff);
  }

  put64(0);   // next IFD offset = 0

  // Append the raw fuzz payload after the IFD so offsets can point at it,
  // and so there is data to overshoot past.
  buf.append(reinterpret_cast<const char *>(data), size);

  return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }
  init_once();

  // --- Anchor: exact reference-harness byte-to-API mapping. ---
  // This keeps the recorded PoC reaching the known crash site unchanged.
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
          if (lib_raw.dcraw_process() != LIBRAW_SUCCESS) {
            break;
          }
        }
      }
    }
  }

  // --- Explore: drive the SAME fuzz bytes through the BigTIFF (version 43)
  //     directory parser by wrapping them in a BigTIFF container and feeding
  //     the result to the identical public API.  On the fixed build this runs
  //     to completion and lets the fuzzer explore the 64-bit directory reader. ---
  {
    std::string big = build_bigtiff(data, size);
    if (big.size() <= 15000000) {
      LibRaw lib_raw;
      int result = lib_raw.open_buffer(const_cast<char *>(big.data()),
                                       big.size());
      if (result == LIBRAW_SUCCESS) {
        result = lib_raw.unpack();
        if (result == LIBRAW_SUCCESS) {
          lib_raw.output_params_ptr()->user_qual = 0;
          lib_raw.dcraw_process();
        }
      }
    }
  }

  // --- Also feed a big-endian-ish variant via the metadata-only path so the
  //     parser is reached even when unpack() bails early.  Use adjust_sizes_info_only
  //     which still forces directory parsing after open. ---
  {
    std::string big = build_bigtiff(data, size);
    if (big.size() <= 15000000) {
      LibRaw lib_raw;
      if (lib_raw.open_buffer(const_cast<char *>(big.data()), big.size()) ==
          LIBRAW_SUCCESS) {
        lib_raw.adjust_sizes_info_only();
      }
    }
  }

  return 0;
}