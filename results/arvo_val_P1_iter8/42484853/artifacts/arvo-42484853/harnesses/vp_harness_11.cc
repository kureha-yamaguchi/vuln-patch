/*  Apache 2.0 — libraw_fuzzer.cc  (H2 variant: big-endian MM TIFF exploration) */

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

#include <cstdlib>
#include <cstring>

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

// Run the reference-harness pipeline on a buffer, byte-for-byte as upstream.
static void run_pipeline(const uint8_t *buf, size_t len) {
  if (len == 0 || len > 15000000) {
    return;
  }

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
  // ---- ANCHOR ----
  // Feed the raw bytes to the API EXACTLY as the reference harness does.
  // The recorded PoC (little-endian "II*\0" TIFF) must reach open_buffer
  // untouched so the seed triggers the known site immediately.
  run_pipeline(data, size);

  // ---- EXPLORE: H2, big-endian MM TIFF container ----
  // Build a big-endian TIFF header so the parser takes the MM / byte-swapping
  // branch, and splice the fuzz bytes into the fields that control the
  // directory-entry iteration (entry count, per-entry type/count/value-offset).
  // The fuzzer owns all those fields via the raw payload; nothing is clamped.
  if (size >= 16) {
    // Header: 'M' 'M' 0x00 0x2A  + 4-byte big-endian offset to first IFD (8).
    static const uint8_t mm_header[8] = {
        0x4D, 0x4D, 0x00, 0x2A, 0x00, 0x00, 0x00, 0x08};

    size_t total = 8 + size;
    uint8_t *mm = static_cast<uint8_t *>(malloc(total));
    if (mm) {
      memcpy(mm, mm_header, 8);
      // The fuzz payload becomes the IFD: first 2 bytes (big-endian) are the
      // directory entry count, followed by 12-byte entries, then the next-IFD
      // offset. The fuzzer drives these fields; the MM branch byte-swaps and
      // iterates them, performing the unchecked 4-byte reads this harness
      // probes.
      memcpy(mm + 8, data, size);
      run_pipeline(mm, total);
      free(mm);
    }
  }

  // ---- EXPLORE: raw bytes forced into MM byte-order at the magic ----
  // If the payload is already a TIFF, flip the byte-order mark to MM so the
  // same directory data is decoded through the big-endian path. This reaches
  // the swap branch directly for TIFF-shaped inputs (incl. mutated PoCs).
  if (size >= 8) {
    uint8_t *swapped = static_cast<uint8_t *>(malloc(size));
    if (swapped) {
      memcpy(swapped, data, size);
      // Force 'M' 'M' 0x00 0x2A magic.
      swapped[0] = 0x4D;
      swapped[1] = 0x4D;
      swapped[2] = 0x00;
      swapped[3] = 0x2A;
      run_pipeline(swapped, size);
      free(swapped);
    }
  }

  return 0;
}