/*  Licensed under the Apache License, Version 2.0 */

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

static const int kOptions[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
static const int kNumOptions = sizeof(kOptions) / sizeof(kOptions[0]);

// Run the full libraw pipeline on a buffer exactly as the reference harness does.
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

  for (int i = 0; i < kNumOptions; i++) {
    lib_raw.output_params_ptr()->user_qual = kOptions[i];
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
  // Feed the raw bytes to the decoder exactly the way the reference harness
  // does.  The recorded PoC is an II (little-endian) TIFF and must take this
  // path unchanged so it still triggers the original site.
  try {
    run_pipeline(reinterpret_cast<const char *>(data), size);
  } catch (...) {
    return 0;
  }

  // ---- EXPLORE: H2 big-endian (MM) TIFF variant ----
  // Build a big-endian TIFF container so the parser takes the MM byte-swapping
  // branch, and splice the fuzz bytes into the IFD-bearing region so the
  // fuzzer owns the big-endian entry count / entry fields.  If only the
  // little-endian decode path was hardened, the MM branch still performs the
  // unchecked 4-byte read.
  if (size >= 8) {
    // Header: 'MM' 0x00 0x2A  then 4-byte big-endian offset to first IFD = 8.
    const size_t header_len = 8;
    std::string mm;
    mm.reserve(header_len + size);
    mm.push_back('M');
    mm.push_back('M');
    mm.push_back('\x00');
    mm.push_back('\x2A');
    mm.push_back('\x00');
    mm.push_back('\x00');
    mm.push_back('\x00');
    mm.push_back('\x08');
    // Everything after the original 8-byte header of the fuzz input becomes
    // the big-endian IFD payload: entry count (2 bytes), 12-byte entries,
    // next-IFD offset.  The fuzzer controls all of these.
    mm.append(reinterpret_cast<const char *>(data) + 8, size - 8);

    try {
      run_pipeline(mm.data(), mm.size());
    } catch (...) {
      return 0;
    }
  }

  // ---- EXPLORE: raw fuzz bytes with forced MM magic ----
  // A second, lighter variant: overwrite only the first 4 bytes with the MM
  // magic+version, leaving the rest (including whatever offset the fuzzer
  // placed) intact, so the big-endian path reads the existing offset/count
  // fields through the swapping branch.
  if (size >= 8) {
    std::string mm2(reinterpret_cast<const char *>(data), size);
    mm2[0] = 'M';
    mm2[1] = 'M';
    mm2[2] = '\x00';
    mm2[3] = '\x2A';
    try {
      run_pipeline(mm2.data(), mm2.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}