#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <libraw.h>

// H2 exploration: drive the same LibRaw decode API the reference harness uses,
// but also try the big-endian (MM) sibling path. We MUST keep the exact
// byte-to-API mapping for the recorded PoC: feed (data, size) straight to
// open_buffer() just like the reference harness, so the seeded PoC still
// triggers the original crash immediately. Then, as exploration, we run a
// second pass over a byte-order-flipped copy of the same input to reach the
// MM decode branch.

static int run_decode(const uint8_t *buf, size_t len) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), len);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  int options[] = {0, 1, 2, 3, 4, 11, 12};
  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb, matching the reference harness.
  if (size > 15000000) {
    return 0;
  }

  // ---- Primary path: EXACT reference byte-to-API mapping ----
  // This keeps the recorded PoC valid (II little-endian TIFF -> open_buffer).
  try {
    run_decode(data, size);
  } catch (...) {
    return 0;
  }

  // ---- Exploration (H2): big-endian MM TIFF sibling path ----
  // Produce a byte-swapped copy so a TIFF-style parser takes the MM branch,
  // then drive the same decode API over it. We flip the TIFF byte-order mark
  // and swap the 16-bit words of the header region so the big-endian decode
  // path exercises the same unchecked count/offset reads.
  if (size >= 8) {
    std::string mm;
    mm.assign(reinterpret_cast<const char *>(data), size);

    // Force the MM byte-order mark + big-endian version 42.
    // Classic TIFF big-endian header: 4D 4D 00 2A + 4-byte big-endian IFD off.
    mm[0] = 0x4D; // 'M'
    mm[1] = 0x4D; // 'M'
    mm[2] = 0x00;
    mm[3] = 0x2A;

    // Byte-swap the 4-byte IFD offset so the value the fuzzer put there as
    // little-endian becomes a big-endian offset into the same buffer.
    std::swap(mm[4], mm[7]);
    std::swap(mm[5], mm[6]);

    try {
      run_decode(reinterpret_cast<const uint8_t *>(mm.data()), mm.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}