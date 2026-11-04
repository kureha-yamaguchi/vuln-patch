/* H2: big-endian IFD parser (MM\0*) — TIFF count/offset over-read sibling.
   Keep the reference harness byte-to-API mapping: pass (data,size) straight
   to LibRaw::open_buffer, which drives the TIFF/IFD directory parser. Explore
   the big-endian dialect by splicing a MM\0* header in front when the fuzzer
   asks for it, while still feeding the raw PoC bytes unchanged on the primary
   path so the recorded II*\0 seed keeps triggering. */

#include <stddef.h>
#include <stdint.h>

#include <string>
#include <vector>

#include <libraw.h>

// Drive one buffer through the TIFF/IFD metadata parser only.
// We deliberately stop after open_buffer so crashes come from the
// directory/count/offset parsing region, not from later unpack/process
// stages (e.g. the parseCanonMakernotes global-array over-read or the
// reference harness's own options[] loop bug).
static void run_open(const uint8_t *buf, size_t len) {
  if (len == 0 || len > 15000000) return;
  LibRaw lib_raw;
  // open_buffer parses the container header + IFD directories, following
  // trusted count/offset fields read from the file — the root-cause region.
  lib_raw.open_buffer(const_cast<char *>(reinterpret_cast<const char *>(buf)),
                      len);
  // Also exercise the metadata-parsed state once, but keep it to adjust_sizes
  // style light touches that stay inside the already-parsed directory data.
  // (No unpack/dcraw_process: those reach unrelated decoder paths.)
  lib_raw.recycle();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) return 0;
  if (size > 15000000) return 0;

  // ---- Primary path: feed the PoC bytes to the API exactly as the
  // reference harness does. This preserves the seed's trigger for the
  // little-endian (II*\0) directory parser (H1-style) and keeps the
  // big-endian seed valid once the fuzzer mutates bytes 0..3 to MM\0*. ----
  run_open(data, size);

  // ---- Exploration: synthesize a big-endian (MM\0*) classic-TIFF
  // container and splice the fuzzer-controlled count/offset fields into the
  // first IFD entry, so the big-endian directory-reading branch is driven
  // directly even from a little-endian seed. The fuzzer owns the controlling
  // fields (tag/type/count/value-offset) in big-endian order. ----
  {
    // Carve controlling fields from the tail of the input so mutations of the
    // PoC drive them across the whole range (no clamping to safe values).
    const uint8_t *p = data;
    size_t n = size;

    // Big-endian helpers.
    auto be16 = [](std::vector<uint8_t> &v, uint16_t x) {
      v.push_back((uint8_t)(x >> 8));
      v.push_back((uint8_t)(x & 0xff));
    };
    auto be32 = [](std::vector<uint8_t> &v, uint32_t x) {
      v.push_back((uint8_t)(x >> 24));
      v.push_back((uint8_t)(x >> 16));
      v.push_back((uint8_t)(x >> 8));
      v.push_back((uint8_t)(x & 0xff));
    };

    // Pull raw field values from the fuzz bytes.
    auto rd16 = [&](size_t off) -> uint16_t {
      if (off + 1 >= n) return 0;
      return (uint16_t)((p[off] << 8) | p[off + 1]);
    };
    auto rd32 = [&](size_t off) -> uint32_t {
      if (off + 3 >= n) return 0;
      return (uint32_t)((p[off] << 24) | (p[off + 1] << 16) |
                        (p[off + 2] << 8) | p[off + 3]);
    };

    uint16_t ntags = (uint16_t)((rd16(0) % 4) + 1); // 1..4 entries
    std::vector<uint8_t> t;
    t.reserve(16 + 16 * ntags + 64 + n);

    // Header: MM 00 2A (big-endian classic TIFF), IFD offset = 8.
    t.push_back('M');
    t.push_back('M');
    be16(t, 0x002A);
    be32(t, 8); // IFD at offset 8

    // Directory entry count.
    be16(t, ntags);

    for (uint16_t i = 0; i < ntags; i++) {
      size_t base = 2 + (size_t)i * 8; // vary the slice per entry
      uint16_t tag   = rd16(base);
      uint16_t type  = rd16(base + 2);
      uint32_t count = rd32(base + 4);
      uint32_t voff  = rd32(base + 8);

      // Give the parser realistic-but-attacker-controlled tags: mix in a few
      // well-known tags so the directory reader indexes value arrays.
      static const uint16_t known[] = {
          256 /*ImageWidth*/, 257 /*ImageLength*/, 258 /*BitsPerSample*/,
          273 /*StripOffsets*/, 279 /*StripByteCounts*/, 320 /*ColorMap*/,
          322 /*TileWidth*/,  324 /*TileOffsets*/,     325 /*TileByteCounts*/};
      if ((tag & 1) == 0) {
        tag = known[(base / 8) % (sizeof(known) / sizeof(known[0]))];
      }

      be16(t, tag);
      be16(t, type);    // fuzzer-controlled type (drives per-type sizing)
      be32(t, count);   // fuzzer-controlled count (the unbounded field)
      be32(t, voff);    // fuzzer-controlled value/offset (into/beyond buffer)
    }

    // Next IFD offset (fuzzer controlled too — can point past buffer).
    be32(t, rd32(2));

    // Append the remaining payload so value/offset fields can land somewhere
    // real, and so byte-order-dependent array reads have data to over-read.
    t.insert(t.end(), p, p + n);

    run_open(t.data(), t.size());
  }

  return 0;
}