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

// Run the full decode pipeline over a buffer exactly the way the reference
// harness does: open_buffer -> unpack -> dcraw_process across every
// interpolation mode. This is the byte-to-API mapping the PoC was shaped for.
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

  const InterpolationOptions options[] = {Linear, Vng,  Ppg,        Ahd,
                                          Dcb,    Dht,  AhdModified};
  const int num_options = static_cast<int>(sizeof(options) / sizeof(options[0]));

  for (int i = 0; i < num_options; i++) {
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
  // Feed the raw bytes straight into the decoder, identical to the reference
  // harness. This keeps the recorded PoC a valid, immediately-triggering seed:
  // the entry-count / tag-count / offset-array fields embedded in (data,size)
  // are trusted by the parser and read past the end of the in-memory buffer.
  try {
    run_pipeline(reinterpret_cast<const char *>(data), size);
  } catch (...) {
    return 0;
  }

  // ---- EXPLORE: H2, the big-endian (MM) decode branch ----
  // Same unchecked count/offset reads, but routed through the byte-swapping
  // path. We derive a second buffer from the same fuzz bytes by flipping the
  // byte-order mark of a TIFF-style header in place, so the parser takes the MM
  // branch and re-reads the attacker-controlled fields through byte-swap.
  // We only attempt this when the input looks like a classic TIFF container
  // (II*\0 little-endian) so the fuzzer can drive the MM branch with the same
  // controlling fields, letting mutations vary the entry count / offsets.
  if (size >= 8 && data[0] == 0x49 && data[1] == 0x49 && data[2] == 0x2a &&
      data[3] == 0x00) {
    std::string mm;
    mm.assign(reinterpret_cast<const char *>(data), size);

    // Convert the little-endian header into a big-endian one in place:
    //   bytes 0..1 : "MM"
    //   bytes 2..3 : 0x00 0x2a  (version 42, big-endian)
    //   bytes 4..7 : byte-swap the 4-byte IFD offset
    mm[0] = 0x4d;  // 'M'
    mm[1] = 0x4d;  // 'M'
    mm[2] = 0x00;
    mm[3] = 0x2a;
    char o0 = mm[4], o1 = mm[5], o2 = mm[6], o3 = mm[7];
    mm[4] = o3;
    mm[5] = o2;
    mm[6] = o1;
    mm[7] = o0;

    try {
      run_pipeline(mm.data(), mm.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}