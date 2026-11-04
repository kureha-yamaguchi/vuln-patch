#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// H3: BigTIFF directory reader exploration for LibRaw's TIFF-based parser.
//
// The recorded PoC is a classic little-endian TIFF (II*\0 ...) that reaches the
// unchecked IFD count/offset read. We must feed the PoC bytes to the API exactly
// the way the reference harness does (open_buffer(data,size) + unpack + process)
// so the seeded PoC still crashes the vulnerable build. On top of that, we add a
// *second* pass that rewrites the header into a BigTIFF container (II + magic 43,
// 8-byte offsets) so the fuzzer, as it mutates the PoC, starts exercising the
// 64-bit directory parser branch that the classic-path fix may not cover.

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

static void run_pipeline(const uint8_t *buf, size_t size) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), size);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (keep the reference harness's size gate).
  if (size > 15000000) {
    return 0;
  }

  // -------------------------------------------------------------------------
  // PASS 1: ANCHOR. Feed the raw bytes to the API exactly as the reference
  // harness does. This preserves the seeded PoC's bytes-to-API mapping so the
  // recorded little-endian classic-TIFF crash still reproduces on the vulnerable
  // build.
  // -------------------------------------------------------------------------
  run_pipeline(data, size);

  // -------------------------------------------------------------------------
  // PASS 2: EXPLORE H3. Build a BigTIFF container around the same fuzz bytes so
  // the library is driven down the 64-bit directory parser branch (II + magic
  // 43, offset-size 8). The fuzzer owns the 64-bit count/value/offset fields via
  // the spliced-in bytes, giving it the whole range (no clamping to "safe"
  // values).
  //
  // BigTIFF classic header layout:
  //   [0..1]  byte order "II"
  //   [2..3]  version 43 (0x2B)
  //   [4..5]  bytesize of offsets = 8
  //   [6..7]  reserved = 0
  //   [8..15] offset to first IFD (64-bit)
  // BigTIFF IFD:
  //   [n..n+7]   entry count (64-bit)
  //   each entry (20 bytes): tag(2) type(2) count(8) value/offset(8)
  //   after entries: 64-bit next-IFD offset
  // -------------------------------------------------------------------------
  if (size >= 32) {
    std::string tiff;
    tiff.reserve(size + 64);

    auto put16 = [&](uint16_t v) {
      tiff.push_back((char)(v & 0xff));
      tiff.push_back((char)((v >> 8) & 0xff));
    };
    auto put64 = [&](uint64_t v) {
      for (int i = 0; i < 8; i++)
        tiff.push_back((char)((v >> (8 * i)) & 0xff));
    };

    // Header.
    tiff.push_back('I');
    tiff.push_back('I');
    put16(43);   // BigTIFF version
    put16(8);    // offset bytesize
    put16(0);    // reserved
    put64(16);   // first IFD immediately after the 16-byte header

    // One fuzzer-controlled IFD entry. Carve the controlling 64-bit count and
    // value/offset fields directly from the fuzz input so libFuzzer can drive
    // them past the end of the buffer.
    uint64_t entry_count = 1;
    uint16_t tag = 0x0111;   // StripOffsets, exercises array-read path
    uint16_t type = 4;       // LONG
    uint64_t val_count = 0;
    uint64_t val_offset = 0;

    size_t p = 0;
    auto take = [&](size_t n) -> uint64_t {
      uint64_t v = 0;
      for (size_t i = 0; i < n && p < size; i++, p++)
        v |= (uint64_t)data[p] << (8 * i);
      return v;
    };

    entry_count = take(8);
    if (entry_count == 0) entry_count = 1;
    if (entry_count > 64) entry_count = 64; // keep container small/fast
    tag = (uint16_t)take(2);
    type = (uint16_t)take(2);
    val_count = take(8);     // UNCLAMPED: fuzzer owns the count
    val_offset = take(8);    // UNCLAMPED: fuzzer owns the offset

    put64(entry_count);
    // First entry: fully fuzzer-controlled fields.
    put16(tag);
    put16(type);
    put64(val_count);
    put64(val_offset);

    // Remaining entries derived from the rest of the fuzz bytes so multiple
    // tags get unchecked count/offset values.
    for (uint64_t e = 1; e < entry_count; e++) {
      put16((uint16_t)take(2));          // tag
      uint16_t t = (uint16_t)take(2);
      put16(t ? t : 4);                   // type
      put64(take(8));                     // count (unclamped)
      put64(take(8));                     // value/offset (unclamped)
    }

    // Next IFD offset (fuzzer-controlled too).
    put64(take(8));

    // Append remaining raw fuzz bytes as trailing payload / value area so that
    // offsets pointing into this region find mutated data.
    if (p < size) {
      tiff.append(reinterpret_cast<const char *>(data + p), size - p);
    }

    run_pipeline(reinterpret_cast<const uint8_t *>(tiff.data()), tiff.size());
  }

  return 0;
}