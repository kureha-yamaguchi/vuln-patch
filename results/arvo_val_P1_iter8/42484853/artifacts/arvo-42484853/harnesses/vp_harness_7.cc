#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <libraw.h>

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

// Run the exact reference-harness pipeline on a buffer.
static void run_pipeline(const char *buf, size_t len) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(const_cast<char *>(buf), len);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  for (int i = 0; i < (int)(sizeof(options) / sizeof(options[0])); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  // ---- ANCHOR ----
  // Feed the raw bytes to the decoder EXACTLY as the reference harness does.
  // This preserves the recorded PoC's byte-to-API mapping so the seed still
  // triggers the original little-endian II path.
  try {
    run_pipeline(reinterpret_cast<const char *>(data), size);
  } catch (...) {
    return 0;
  }

  // ---- EXPLORE (H2): big-endian MM TIFF container ----
  // Splice the fuzz bytes into a big-endian TIFF so the parser takes the MM
  // byte-swapping branch. The fuzzer owns the IFD entry count and entry
  // fields; we do not clamp them to safe values.
  //
  // Only build the MM variant when the input itself looks like a TIFF so we
  // don't waste cycles, but still let the fuzzer drive the controlling fields.
  if (size >= 8) {
    try {
      // Build an 8-byte big-endian TIFF header:
      //   'M' 'M' 0x00 0x2A  (big-endian magic + version 42)
      //   4-byte big-endian offset to the first IFD = 0x00000008
      // then append the fuzzer-controlled bytes (which carry the IFD entry
      // count and 12-byte entries, interpreted big-endian).
      std::string mm;
      mm.reserve(size + 8);
      static const char hdr[8] = {
          'M', 'M', 0x00, 0x2A, 0x00, 0x00, 0x00, 0x08};
      mm.append(hdr, 8);

      // Append the original fuzz payload past the header. If the payload
      // already starts with its own TIFF header (II*/MM*), we still splice
      // it in raw so mutation can walk the MM entry-count/offset fields.
      mm.append(reinterpret_cast<const char *>(data), size);

      run_pipeline(mm.data(), mm.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}