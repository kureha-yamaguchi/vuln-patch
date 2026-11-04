#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <libraw.h>

// H3: TIFFFetchNormalTag / BitsPerSample reader.
// Route: feed the raw bytes to the TIFF-handling decode path exactly as the
// reference harness does (open_buffer + unpack + dcraw_process over the full
// input, unchanged), so the recorded PoC still reaches its crash site.
// Then EXPLORE: synthesize a classic little-endian TIFF whose BitsPerSample
// (tag 258) count is large while SamplesPerPixel (tag 277) is small, and drive
// the same library through that container to reach the BitsPerSample indexing
// read along a path the reference harness never builds.

static void run_libraw(const uint8_t *buf, size_t len) {
  if (len > 15000000) return;

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), len);
  if (result != LIBRAW_SUCCESS) return;

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) return;

  int options[] = {0, 1, 2, 3, 4, 11, 12};
  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) return;
  }
}

// Little-endian helpers.
static void put16(std::string &s, uint16_t v) {
  s.push_back((char)(v & 0xff));
  s.push_back((char)((v >> 8) & 0xff));
}
static void put32(std::string &s, uint32_t v) {
  s.push_back((char)(v & 0xff));
  s.push_back((char)((v >> 8) & 0xff));
  s.push_back((char)((v >> 16) & 0xff));
  s.push_back((char)((v >> 24) & 0xff));
}

// Append one classic-TIFF IFD entry (12 bytes).
static void put_entry(std::string &s, uint16_t tag, uint16_t type,
                      uint32_t count, uint32_t value_or_offset) {
  put16(s, tag);
  put16(s, type);
  put32(s, count);
  put32(s, value_or_offset);
}

// Build a classic little-endian TIFF designed to exercise the BitsPerSample
// (258) count vs SamplesPerPixel (277) relation. Carve the controlling fields
// directly from the fuzz bytes so libFuzzer can drive them across the range.
static std::string build_bitspersample_tiff(const uint8_t *data, size_t size) {
  std::string t;

  // Carve controlling fields from the fuzz bytes (no clamping to safe values).
  uint16_t samples_per_pixel = 1;
  uint32_t bits_count = 3;
  uint16_t image_width = 2;
  uint16_t image_length = 2;
  uint16_t photometric = 2;

  if (size >= 1) samples_per_pixel = (uint16_t)(1 + (data[0] & 0x07));
  if (size >= 3) bits_count = (uint32_t)(data[1] | (data[2] << 8));
  if (size >= 4) image_width = (uint16_t)(1 + (data[3] & 0x0f));
  if (size >= 5) image_length = (uint16_t)(1 + (data[4] & 0x0f));
  if (size >= 6) photometric = (uint16_t)(data[5] & 0x07);

  // Header: "II" + 42 + offset to IFD.
  t.push_back('I');
  t.push_back('I');
  put16(t, 42);
  put32(t, 8); // IFD immediately after header.

  // We will place the BitsPerSample array at an offset after the IFD.
  // IFD layout: 2-byte count + N*12-byte entries + 4-byte next-offset.
  const uint16_t num_entries = 9;
  uint32_t ifd_start = 8;
  uint32_t ifd_size = 2 + (uint32_t)num_entries * 12 + 4;
  uint32_t bps_array_offset = ifd_start + ifd_size;

  // BitsPerSample value array: bits_count 16-bit entries (filled with 8).
  // Build it first so we can also append image data after it.
  std::string bps_array;
  // Guard array build so we don't allocate absurd amounts of memory.
  uint32_t build_count = bits_count;
  if (build_count > 4096) build_count = 4096;
  for (uint32_t i = 0; i < build_count; i++) put16(bps_array, 8);

  uint32_t strip_offset = bps_array_offset + (uint32_t)bps_array.size();

  // Minimal strip data.
  std::string strip;
  uint32_t pixels = (uint32_t)image_width * (uint32_t)image_length *
                    (uint32_t)samples_per_pixel;
  if (pixels == 0) pixels = 1;
  if (pixels > 65536) pixels = 65536;
  for (uint32_t i = 0; i < pixels; i++) strip.push_back((char)0x80);

  // Build IFD. TIFF requires entries in ascending tag order.
  put16(t, num_entries);

  // 256 ImageWidth (SHORT)
  put_entry(t, 256, 3, 1, image_width);
  // 257 ImageLength (SHORT)
  put_entry(t, 257, 3, 1, image_length);
  // 258 BitsPerSample (SHORT) — count is the fuzzer-controlled field.
  // If count <= 2 it fits inline (value_or_offset holds the data), else offset.
  if (bits_count <= 2) {
    uint32_t inline_val = 0x00080008;
    put_entry(t, 258, 3, bits_count, inline_val);
  } else {
    // Note: declared count (bits_count) may be larger than the actual array
    // we stored (build_count) — that mismatch is intentional.
    put_entry(t, 258, 3, bits_count, bps_array_offset);
  }
  // 259 Compression (SHORT) = 1 (none)
  put_entry(t, 259, 3, 1, 1);
  // 262 PhotometricInterpretation (SHORT)
  put_entry(t, 262, 3, 1, photometric);
  // 273 StripOffsets (LONG)
  put_entry(t, 273, 4, 1, strip_offset);
  // 277 SamplesPerPixel (SHORT) — small vs BitsPerSample count.
  put_entry(t, 277, 3, 1, samples_per_pixel);
  // 278 RowsPerStrip (SHORT)
  put_entry(t, 278, 3, 1, image_length);
  // 279 StripByteCounts (LONG)
  put_entry(t, 279, 4, 1, (uint32_t)strip.size());

  // Next IFD offset = 0 (none).
  put32(t, 0);

  // Append BitsPerSample array, then strip data.
  t += bps_array;
  t += strip;

  return t;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static bool initialized = false;
  if (!initialized) {
    initialized = true;
  }

  // 1) Anchor: feed the raw bytes exactly as the reference harness does, so
  //    the recorded PoC reaches its crash site with the same byte-to-API map.
  run_libraw(data, size);

  // 2) Explore: build a BitsPerSample-focused TIFF from the same fuzz bytes
  //    and drive the library through it to reach the per-sample array read.
  std::string tiff = build_bitspersample_tiff(data, size);
  run_libraw(reinterpret_cast<const uint8_t *>(tiff.data()), tiff.size());

  return 0;
}