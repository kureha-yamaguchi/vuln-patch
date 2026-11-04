/*  Copyright 2020 Google Inc.
Licensed under the Apache License, Version 2.0 (the "License");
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

// Run the reference pipeline on a buffer exactly like the original harness.
static void run_pipeline(const uint8_t *buf, size_t len) {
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

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb,    Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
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

  // ---------------------------------------------------------------------
  // ANCHOR: feed the raw PoC bytes to the API exactly as the reference
  // harness does.  This keeps the recorded seed a valid crash reproducer
  // and exercises the trusted-count/offset TIFF parse path directly.
  // ---------------------------------------------------------------------
  try {
    run_pipeline(data, size);
  } catch (...) {
    return 0;
  }

  // ---------------------------------------------------------------------
  // EXPLORE (H2): big-endian MM variant.
  //
  // The PoC is a little-endian (II) TIFF.  The same count/offset fields
  // are decoded through a byte-swapping branch when the byte-order mark
  // is MM.  If the little-endian path was hardened but the MM branch was
  // not, the big-endian decode still performs the unchecked 4-byte read.
  //
  // We take the ORIGINAL fuzz bytes and only flip the byte-order mark /
  // magic to force the MM decode path, byte-swapping the fixed header
  // fields we understand (byte order + 42 magic + first IFD offset) so
  // the parser actually enters the big-endian branch instead of bailing.
  // Everything else is left as-is so the fuzzer's mutations of the PoC
  // drive the count/offset fields in big-endian form.
  // ---------------------------------------------------------------------
  if (size >= 8) {
    std::string be(reinterpret_cast<const char *>(data), size);

    // Force 'MM' byte-order mark.
    be[0] = 0x4D; // 'M'
    be[1] = 0x4D; // 'M'

    // Magic 42 in big-endian: 00 2A.
    be[2] = 0x00;
    be[3] = 0x2A;

    // The PoC's IFD offset was stored little-endian at bytes 4..7.
    // Re-emit it big-endian so the MM decoder reaches the same IFD.
    uint8_t o0 = static_cast<uint8_t>(be[4]);
    uint8_t o1 = static_cast<uint8_t>(be[5]);
    uint8_t o2 = static_cast<uint8_t>(be[6]);
    uint8_t o3 = static_cast<uint8_t>(be[7]);
    be[4] = static_cast<char>(o3);
    be[5] = static_cast<char>(o2);
    be[6] = static_cast<char>(o1);
    be[7] = static_cast<char>(o0);

    try {
      run_pipeline(reinterpret_cast<const uint8_t *>(be.data()), be.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}