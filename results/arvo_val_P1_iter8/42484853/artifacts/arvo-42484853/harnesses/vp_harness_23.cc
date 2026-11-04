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

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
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

  // --- ANCHOR ---------------------------------------------------------------
  // Feed the raw bytes to the decoder exactly as the reference harness does.
  // This keeps the recorded PoC a valid seed that reaches the same library
  // crash site through the unmodified decode path.
  try {
    run_pipeline(reinterpret_cast<const char *>(data), size);
  } catch (...) {
    return 0;
  }

  // --- EXPLORE (H2: big-endian MM TIFF) ------------------------------------
  // Build a big-endian TIFF container from the fuzz bytes so the parser takes
  // the MM byte-swapping branch. We only synthesise the 8-byte header
  // (magic + version + IFD offset) and let the fuzzer own everything after it,
  // including the big-endian IFD entry count and the 12-byte entries. The
  // controlling fields (entry count, per-tag count/type, offsets) are left
  // entirely under fuzzer control -- no clamping.
  if (size >= 12) {
    // The fuzzer supplies the IFD offset in the first 4 payload bytes so it
    // can point the directory anywhere (including past the buffer).
    uint32_t ifd_off =
        (static_cast<uint32_t>(data[0]) << 24) |
        (static_cast<uint32_t>(data[1]) << 16) |
        (static_cast<uint32_t>(data[2]) << 8) |
        (static_cast<uint32_t>(data[3]));

    size_t be_len = size;  // same length as original payload
    char *be = static_cast<char *>(malloc(be_len));
    if (be) {
      // Copy the fuzz bytes as the body, then overwrite the 8-byte header.
      memcpy(be, data, be_len);

      // Big-endian TIFF magic: 'M' 'M' 0x00 0x2A
      be[0] = 0x4D;
      be[1] = 0x4D;
      be[2] = 0x00;
      be[3] = 0x2A;

      // Big-endian 4-byte offset to the first IFD, taken from fuzz bytes.
      be[4] = static_cast<char>((ifd_off >> 24) & 0xFF);
      be[5] = static_cast<char>((ifd_off >> 16) & 0xFF);
      be[6] = static_cast<char>((ifd_off >> 8) & 0xFF);
      be[7] = static_cast<char>(ifd_off & 0xFF);

      try {
        run_pipeline(be, be_len);
      } catch (...) {
        free(be);
        return 0;
      }
      free(be);
    }
  }

  return 0;
}