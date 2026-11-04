#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// H2 exploration: drive the PoC bytes through the exact same mapping the
// reference harness uses (open_buffer(data,size) -> unpack -> dcraw_process),
// so the recorded PoC still triggers immediately. Then, around that anchor,
// also try a big-endian (MM) rewrite of the TIFF header carved from the same
// bytes, to reach the byte-swapping decode branch for the same root cause.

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

  int options[] = {0, 1, 2, 3, 4, 11, 12};
  const int n_options = sizeof(options) / sizeof(options[0]);

  for (int i = 0; i < n_options; i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];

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

  // ANCHOR: feed the PoC bytes exactly as the reference harness does.
  try {
    run_pipeline(data, size);
  } catch (...) {
    return 0;
  }

  // EXPLORE (H2): produce a big-endian (MM) variant of the same buffer so the
  // parser takes the byte-swapping branch. We only transform the TIFF header
  // bytes (endianness mark + version word), swapping the 4-byte IFD offset so
  // the fuzzer can drive the big-endian decode path with the same payload.
  if (size >= 8) {
    std::string mm(reinterpret_cast<const char *>(data), size);

    // Force MM byte-order mark + big-endian version 42.
    mm[0] = 0x4D; // 'M'
    mm[1] = 0x4D; // 'M'
    mm[2] = 0x00;
    mm[3] = 0x2A;

    // The original little-endian IFD offset is at bytes [4..7]; re-emit it as
    // big-endian so the MM decoder resolves the same directory location.
    uint32_t ifd_off = (uint32_t)(uint8_t)data[4] |
                       ((uint32_t)(uint8_t)data[5] << 8) |
                       ((uint32_t)(uint8_t)data[6] << 16) |
                       ((uint32_t)(uint8_t)data[7] << 24);
    mm[4] = (char)((ifd_off >> 24) & 0xFF);
    mm[5] = (char)((ifd_off >> 16) & 0xFF);
    mm[6] = (char)((ifd_off >> 8) & 0xFF);
    mm[7] = (char)(ifd_off & 0xFF);

    try {
      run_pipeline(reinterpret_cast<const uint8_t *>(mm.data()), mm.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}