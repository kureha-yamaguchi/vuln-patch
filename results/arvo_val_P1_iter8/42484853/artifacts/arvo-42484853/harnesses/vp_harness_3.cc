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

// Feed the raw bytes to the decoder exactly as the reference harness does.
// This preserves the PoC's byte-to-API mapping so the recorded PoC still
// triggers, while the fuzzer's mutations explore the MM (big-endian) decode
// path and other sibling routes.
static int run_decode(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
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
  // 1) ANCHOR: feed the raw bytes exactly as the reference harness does.
  //    The recorded PoC (II* little-endian TIFF) still reaches the bug here.
  try {
    run_decode(data, size);
  } catch (...) {
    return 0;
  }

  // 2) EXPLORE (H2): big-endian MM TIFF.
  //    Build a variant container whose header forces the parser into the
  //    byte-swapping MM branch, then splice the fuzz bytes (minus their own
  //    leading byte-order mark) into the body so the fuzzer owns the
  //    big-endian entry count / tag-count / offset fields unclamped.
  if (size >= 8) {
    // Copy the original bytes, but overwrite the byte-order mark + magic to
    // force the big-endian (MM) decode path. We keep the rest of the bytes
    // (including the IFD offset and all tag data) intact so mutations of the
    // PoC flow straight into the MM count/offset reads.
    std::string mm;
    mm.resize(size);
    memcpy(&mm[0], data, size);
    // 'MM' + big-endian 0x002A version mark.
    mm[0] = 0x4D; // 'M'
    mm[1] = 0x4D; // 'M'
    mm[2] = 0x00;
    mm[3] = 0x2A;

    try {
      run_decode(reinterpret_cast<const uint8_t *>(mm.data()), mm.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}