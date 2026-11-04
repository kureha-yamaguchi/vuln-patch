#include <stddef.h>
#include <stdint.h>

#include <string>
#include <vector>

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

// Drive the parsed state through the decode pipeline, reproducing the
// reference harness's loop structure (same bytes-to-API mapping, same
// options-array iteration) so the PoC remains a valid seed.
static void run_pipeline(const uint8_t *buf, size_t len) {
  if (len > 15000000) {
    return;
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), len);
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
  // ANCHOR: feed the raw PoC bytes to the decoder exactly as the reference
  // harness does — same construction, no prefix, no re-encoding. This keeps
  // the recorded PoC a valid seed that hits the little-endian (II) path.
  try {
    run_pipeline(data, size);
  } catch (...) {
    return 0;
  }

  // EXPLORE (H2): build a big-endian (MM) TIFF container in the harness and
  // splice the fuzz bytes into the IFD fields that matter, so the parser takes
  // the byte-swapping branch. The fuzzer owns the big-endian entry count and
  // the per-entry count/type/offset fields; we do NOT clamp them to safe
  // values — the whole range is handed to libFuzzer so the unchecked 4-byte
  // read in the MM decode path can be reached.
  if (size >= 16) {
    std::vector<uint8_t> mm;
    mm.reserve(size + 16);

    // TIFF big-endian header: 'MM' 0x002A  + 4-byte IFD offset = 8.
    mm.push_back('M');
    mm.push_back('M');
    mm.push_back(0x00);
    mm.push_back(0x2A);
    mm.push_back(0x00);
    mm.push_back(0x00);
    mm.push_back(0x00);
    mm.push_back(0x08);

    // IFD entry count (big-endian 16-bit) taken straight from the fuzz input:
    // this is the trusted directory-entry count the loop iterates over.
    mm.push_back(data[0]);
    mm.push_back(data[1]);

    // The remaining fuzz bytes become the IFD entries + tag data region.
    // Each 12-byte entry carries tag/type/count/offset fields through the
    // big-endian byte-swapping decode; counts/offsets are left attacker-
    // controlled so an out-of-bounds 4-byte read can occur.
    mm.insert(mm.end(), data + 2, data + size);

    try {
      run_pipeline(mm.data(), mm.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}