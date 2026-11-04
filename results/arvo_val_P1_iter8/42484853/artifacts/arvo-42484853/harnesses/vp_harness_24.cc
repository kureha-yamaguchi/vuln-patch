#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <libraw.h>

// Interpolation options exactly as the reference harness uses them.
enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

// Run the full reference pipeline on a buffer. Returns after first failure.
static void run_pipeline(const uint8_t *buf, size_t len) {
  if (len > 15000000) return;

  LibRaw lib_raw;

  int result;
  try {
    result = lib_raw.open_buffer(
        const_cast<char*>(reinterpret_cast<const char*>(buf)), len);
  } catch (...) {
    return;
  }
  if (result != LIBRAW_SUCCESS) return;

  try {
    result = lib_raw.unpack();
  } catch (...) {
    return;
  }
  if (result != LIBRAW_SUCCESS) return;

  const InterpolationOptions options[] = {
      Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
  const int n_options = sizeof(options) / sizeof(options[0]);

  for (int i = 0; i < n_options; i++) {
    try {
      lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);
      result = lib_raw.dcraw_process();
    } catch (...) {
      return;
    }
    if (result != LIBRAW_SUCCESS) return;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;
  if (size > 15000000) return 0;

  // ---- ANCHOR ----
  // Feed the PoC bytes to the API exactly as the reference harness does:
  // raw (data, size) straight into open_buffer, no prefix consumed, no
  // re-encoding. This keeps the recorded little-endian (II) PoC a valid
  // crashing seed.
  run_pipeline(data, size);

  // ---- EXPLORE: H2 big-endian (MM) TIFF variant ----
  // Build a big-endian TIFF container in the harness and splice the fuzz
  // bytes into the IFD region, so the parser takes the MM / byte-swapping
  // branch. The fuzzer owns the big-endian entry count and entry fields,
  // which are the count/offset fields named in the root cause. We do NOT
  // clamp them to safe values.
  //
  // Big-endian TIFF header layout:
  //   bytes 0..1  : "MM"          (0x4D 0x4D) big-endian marker
  //   bytes 2..3  : 0x00 0x2A     magic 42, big-endian
  //   bytes 4..7  : IFD offset    big-endian (point to byte 8)
  //   byte  8..   : IFD data taken from the fuzz input unchanged
  //
  // By copying the entire fuzz payload after the 8-byte header, the IFD
  // entry-count field and the 12-byte entries come straight from the
  // mutated bytes, read through the big-endian decode path.
  {
    const size_t hdr = 8;
    size_t total = hdr + size;
    if (total <= 15000000) {
      uint8_t *mm = static_cast<uint8_t*>(malloc(total));
      if (mm) {
        mm[0] = 0x4D; // 'M'
        mm[1] = 0x4D; // 'M'
        mm[2] = 0x00;
        mm[3] = 0x2A; // 42 big-endian
        // IFD offset = 8, big-endian.
        mm[4] = 0x00;
        mm[5] = 0x00;
        mm[6] = 0x00;
        mm[7] = 0x08;
        memcpy(mm + hdr, data, size);

        run_pipeline(mm, total);
        free(mm);
      }
    }
  }

  // ---- EXPLORE: H2 variant 2 ----
  // Same MM header, but overlay the big-endian IFD-offset field with
  // fuzzer-controlled bytes so the "offset to first IFD" itself can point
  // outside the mapped buffer (another of the controlled fields named in
  // the root cause), still through the byte-swapping branch.
  if (size >= 4) {
    const size_t hdr = 8;
    size_t total = hdr + size;
    if (total <= 15000000) {
      uint8_t *mm = static_cast<uint8_t*>(malloc(total));
      if (mm) {
        mm[0] = 0x4D;
        mm[1] = 0x4D;
        mm[2] = 0x00;
        mm[3] = 0x2A;
        // IFD offset taken directly from the first 4 fuzz bytes,
        // interpreted big-endian by the decoder -- unclamped.
        mm[4] = data[0];
        mm[5] = data[1];
        mm[6] = data[2];
        mm[7] = data[3];
        memcpy(mm + hdr, data, size);

        run_pipeline(mm, total);
        free(mm);
      }
    }
  }

  return 0;
}