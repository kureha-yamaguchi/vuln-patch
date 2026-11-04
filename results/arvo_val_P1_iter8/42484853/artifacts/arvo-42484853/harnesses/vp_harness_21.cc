/*  Copyright 2020 Google Inc.
    Licensed under the Apache License, Version 2.0
*/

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

static void run_pipeline(const char *buf, size_t size) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(const_cast<char *>(buf), size);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb, Dht, AhdModified};
  const int n = sizeof(options) / sizeof(options[0]);

  for (int i = 0; i < n; i++) {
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

  // ---- ANCHOR: feed the raw PoC bytes to the API EXACTLY as the
  // reference harness does. This preserves the recorded PoC's
  // bytes-to-API mapping so the seed still triggers the original site.
  try {
    run_pipeline(reinterpret_cast<const char *>(data), size);
  } catch (...) {
    return 0;
  }

  // ---- EXPLORE (H2): big-endian MM TIFF variant.
  // Build a separate buffer that forces the MM (big-endian) decode
  // branch, splicing the fuzz bytes into the directory region so the
  // byte-swapping path performs the same unchecked count/offset reads.
  // This does NOT disturb the anchor call above.
  if (size >= 8) {
    std::string mm;
    mm.reserve(size);
    // Big-endian TIFF magic + version: "MM\0\x2A"
    mm.push_back('M');
    mm.push_back('M');
    mm.push_back('\x00');
    mm.push_back('\x2A');
    // Big-endian 4-byte offset to first IFD = 8 (immediately after header)
    mm.push_back('\x00');
    mm.push_back('\x00');
    mm.push_back('\x00');
    mm.push_back('\x08');
    // Append the remaining fuzz bytes verbatim as the IFD region; the
    // fuzzer owns the big-endian entry count and entry fields here.
    if (size > 8) {
      mm.append(reinterpret_cast<const char *>(data) + 8, size - 8);
    }

    try {
      run_pipeline(mm.data(), mm.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}