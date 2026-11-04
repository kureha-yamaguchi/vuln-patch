#include <stddef.h>
#include <stdint.h>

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

// H2: drive the LibRaw decode path, but also give the fuzzer a chance to
// explore the big-endian (MM) TIFF branch by optionally splicing a MM header
// in front of the payload. The PoC (little-endian II TIFF) must still be fed
// to the API exactly as the reference harness does, so the first branch below
// preserves the reference byte-to-API mapping verbatim.

static int process_buffer(const char *buf, size_t len) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(const_cast<char *>(buf), len);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb,    Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  // ---- Anchor: feed the raw bytes exactly as the reference harness does.
  // This keeps the recorded PoC (little-endian II TIFF) a valid seed and
  // reaches the same decode path the bug was found on.
  try {
    process_buffer(reinterpret_cast<const char *>(data), size);
  } catch (...) {
    return 0;
  }

  // ---- Explore H2: big-endian (MM) TIFF variant.
  // Build a MM header in the harness and splice the fuzz bytes into the
  // IFD-count / entry fields so the parser takes the byte-swapping branch.
  // The fuzzer owns the big-endian entry count and entry fields; we do not
  // clamp them, so an out-of-range count/offset can drive the unchecked
  // 4-byte read through the MM decode path.
  if (size >= 8) {
    // TIFF header: "MM" 0x00 0x2A  <4-byte big-endian offset to first IFD>
    // We place the first IFD at offset 8, immediately after the header, and
    // let the fuzz bytes supply the entry count and directory entries.
    std::string mm;
    mm.reserve(size + 8);
    mm.push_back('M');
    mm.push_back('M');
    mm.push_back(0x00);
    mm.push_back(0x2A);
    // big-endian offset to first IFD = 8
    mm.push_back(0x00);
    mm.push_back(0x00);
    mm.push_back(0x00);
    mm.push_back(0x08);

    // Append the (fuzzer-controlled) payload: this provides the big-endian
    // 2-byte IFD entry count followed by the 12-byte entries, whose count/
    // type/offset fields are entirely attacker-controlled.
    mm.append(reinterpret_cast<const char *>(data), size);

    try {
      process_buffer(mm.data(), mm.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}