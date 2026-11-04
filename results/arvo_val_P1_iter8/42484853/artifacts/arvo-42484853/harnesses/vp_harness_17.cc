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

// Run the full reference pipeline on a buffer, faithful to the original target.
static void run_pipeline(const uint8_t *buf, size_t len) {
  if (len > 15000000) {
    return;
  }

  LibRaw lib_raw;

  int result;
  try {
    result = lib_raw.open_buffer(
        const_cast<char *>(reinterpret_cast<const char *>(buf)), len);
  } catch (...) {
    return;
  }
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  try {
    result = lib_raw.unpack();
  } catch (...) {
    return;
  }
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb,    Dht, AhdModified};

  // Faithful to the reference harness: it iterates sizeof(options) times.
  for (int i = 0; i < (int)sizeof(options); i++) {
    int idx = i % (int)(sizeof(options) / sizeof(options[0]));
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[idx]);

    try {
      result = lib_raw.dcraw_process();
    } catch (...) {
      return;
    }
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ------------------------------------------------------------------
  // ANCHOR: feed the raw bytes exactly as the reference harness does.
  // This keeps the recorded PoC (little-endian II TIFF) valid as a seed
  // and reproduces the original crash path unchanged.
  // ------------------------------------------------------------------
  run_pipeline(data, size);

  // ------------------------------------------------------------------
  // EXPLORE (H2): big-endian MM variant.
  //
  // We build a second buffer that forces the parser down the MM
  // (big-endian) decode branch, while reusing the fuzzer's bytes for the
  // IFD entry-count and entry fields so the fuzzer can drive the trusted
  // count/offset fields out of range on the byte-swapping path.
  //
  // We only do this when the input looks like a TIFF-ish body so we don't
  // waste cycles, and we carve the controlling fields explicitly from the
  // fuzz bytes (no clamping to "safe" values).
  // ------------------------------------------------------------------
  if (size >= 8 && size <= 2000000) {
    // Copy the original input, then overwrite the 8-byte TIFF header so the
    // library takes the MM branch. We keep the rest of the bytes (the IFD
    // entry count, 12-byte entries, tag counts/types/offsets) intact and
    // fuzzer-controlled.
    std::string be;
    be.resize(size);
    memcpy(&be[0], data, size);

    // Byte-order mark: 'MM' selects big-endian decode.
    be[0] = 0x4D; // 'M'
    be[1] = 0x4D; // 'M'
    // Version 42, big-endian.
    be[2] = 0x00;
    be[3] = 0x2A;

    // Big-endian 4-byte offset to the first IFD. Carve it from fuzz bytes
    // so the fuzzer can point it anywhere (including past the buffer), but
    // seed it to 8 so there is a reachable directory to start from.
    uint32_t ifd_off = 8;
    if (size >= 12) {
      // Let later mutations steer the offset: derive from existing bytes
      // but bias toward a small in-buffer value initially.
      uint32_t carved = ((uint32_t)(uint8_t)data[4] << 24) |
                        ((uint32_t)(uint8_t)data[5] << 16) |
                        ((uint32_t)(uint8_t)data[6] << 8) |
                        ((uint32_t)(uint8_t)data[7]);
      // Fold the carved value down near the buffer so the IFD is reachable
      // on the first seed, but keep it fuzzer-controlled.
      ifd_off = 8 + (carved % (uint32_t)(size - 7));
    }
    be[4] = (char)((ifd_off >> 24) & 0xFF);
    be[5] = (char)((ifd_off >> 16) & 0xFF);
    be[6] = (char)((ifd_off >> 8) & 0xFF);
    be[7] = (char)(ifd_off & 0xFF);

    run_pipeline(reinterpret_cast<const uint8_t *>(be.data()), be.size());
  }

  return 0;
}