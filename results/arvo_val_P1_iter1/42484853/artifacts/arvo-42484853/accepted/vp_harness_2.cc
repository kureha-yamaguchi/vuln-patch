#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

// Root cause of the observed crash: the interpolation-mode table was walked
// with a byte count (sizeof) instead of an element count. That read past the
// end of the table and handed garbage values to user_qual.
//
// This harness keeps the reference bytes-to-API mapping (open_buffer(data,size)).
// It walks the table correctly. It then deliberately exercises the condition the
// overflow produced: dcraw_process() run repeatedly on the same unpacked state
// with arbitrary, out-of-table user_qual values. Those values come from the
// input's own bytes, so they change as the fuzzer mutates the PoC.
// That probes whether the library tolerates every quality value it can be given.

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

static uint32_t mix(const uint8_t *data, size_t size, size_t salt) {
  uint32_t h = 2166136261u ^ (uint32_t)salt;
  // Sample the tail and a few spread positions so mutations anywhere matter.
  size_t step = size / 64 + 1;
  for (size_t i = 0; i < size; i += step) {
    h ^= data[i];
    h *= 16777619u;
  }
  if (size) {
    h ^= data[size - 1];
    h *= 16777619u;
  }
  return h;
}

static bool process_once(LibRaw &lr, int qual, bool make_image) {
  lr.output_params_ptr()->user_qual = qual;
  int r = lr.dcraw_process();
  if (r != LIBRAW_SUCCESS) return false;
  if (make_image) {
    int err = 0;
    libraw_processed_image_t *img = lr.dcraw_make_mem_image(&err);
    if (img) {
      // Touch the data so any bad size computation is observed.
      volatile unsigned char sink = 0;
      if (img->data_size > 0) {
        sink ^= img->data[0];
        sink ^= img->data[img->data_size - 1];
      }
      (void)sink;
      LibRaw::dcraw_clear_mem(img);
    }
  }
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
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

  static const InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                                 Dcb,    Dht, AhdModified};
  const size_t n_options = sizeof(options) / sizeof(options[0]);

  // 1) Correctly bounded walk of the documented modes, re-entrant on one state.
  for (size_t i = 0; i < n_options; i++) {
    if (!process_once(lib_raw, static_cast<int>(options[i]), i == n_options - 1))
      return 0;
  }

  // 2) Out-of-table user_qual values: the condition the original OOB read
  //    produced (garbage ints past the array). Derived from the input bytes.
  uint32_t h = mix(data, size, 0x9e3779b9u);
  int extra_quals[6];
  extra_quals[0] = (int)(h & 0xff) - 128;   // small negative / positive
  extra_quals[1] = 5 + (int)((h >> 8) % 6); // the gap 5..10 between Dcb and Dht
  extra_quals[2] = 13 + (int)((h >> 12) & 0x0f);
  extra_quals[3] = (int)h;                  // arbitrary 32-bit
  extra_quals[4] = -1;
  extra_quals[5] = (int)(h >> 3) | 0x40000000;

  for (int k = 0; k < 6; k++) {
    // Vary a couple of output params alongside so other code paths in
    // dcraw_process are hit on the same unpacked state.
    libraw_output_params_t *op = lib_raw.output_params_ptr();
    uint32_t hk = mix(data, size, (size_t)k + 1);
    op->half_size = (hk & 1) ? 1 : 0;
    op->four_color_rgb = (hk & 2) ? 1 : 0;
    op->use_camera_wb = (hk & 4) ? 1 : 0;
    op->output_color = (int)((hk >> 4) % 7);
    if (!process_once(lib_raw, extra_quals[k], (hk & 8) != 0))
      break;
  }

  // 3) Re-open the same buffer on the same object and process again
  //    (re-entrant use after recycle).
  lib_raw.recycle();
  result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) return 0;
  if (lib_raw.unpack() != LIBRAW_SUCCESS) return 0;
  process_once(lib_raw, extra_quals[(h >> 20) % 6], true);

  return 0;
}