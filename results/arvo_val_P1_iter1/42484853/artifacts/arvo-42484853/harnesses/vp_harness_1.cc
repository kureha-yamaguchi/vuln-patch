#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

#include <climits>
#include <cstdlib>
#include <cstring>

// The recorded crash is a global-buffer-overflow READ of size 4 directly in
// LLVMFuzzerTestOneInput. The reference harness loops
// `for (i = 0; i < sizeof(options); i++)`. sizeof(options) is 28 bytes, but the
// array holds only 7 ints, so it reads options[7..27] past the end of the
// constant table. Those garbage ints are then fed to dcraw_process() as
// user_qual.
//
// The PoC is an input for which unpack() and dcraw_process() keep succeeding.
// So the underlying question is whether LibRaw tolerates ARBITRARY user_qual
// values, not just the 7 documented ones, and repeated / re-entrant
// processing of the same parsed state.
//
// This harness keeps the bytes-to-API mapping (open_buffer(data, size)). It
// iterates the table with a CORRECT bound, then explicitly drives the
// out-of-range user_qual values that the overread would have produced. It
// also exercises the sibling output entry points on the same parsed state.

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

static void consume_mem_image(LibRaw &lr) {
  int err = 0;
  libraw_processed_image_t *img = lr.dcraw_make_mem_image(&err);
  if (img) {
    // Touch the reported data range to validate the advertised size.
    volatile unsigned char sink = 0;
    if (img->data_size > 0) {
      sink ^= img->data[0];
      sink ^= img->data[img->data_size - 1];
    }
    (void)sink;
    LibRaw::dcraw_clear_mem(img);
  }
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

  // 1) Documented interpolation modes, correctly bounded.
  static const int options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
  const size_t n_opts = sizeof(options) / sizeof(options[0]);
  for (size_t i = 0; i < n_opts; i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  // 2) Sibling path: arbitrary user_qual values (what the overread fed in).
  // A small, input-dependent subset keeps the per-exec cost bounded.
  static const int odd_quals[] = {-1, 5, 6, 7, 8, 9, 10, 13, 100,
                                  INT_MAX, INT_MIN, -2};
  const size_t n_odd = sizeof(odd_quals) / sizeof(odd_quals[0]);
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < size && i < 4096; i++) {
    h = (h ^ data[i]) * 16777619u;
  }
  for (int k = 0; k < 3; k++) {
    int q = odd_quals[(h >> (k * 8)) % n_odd];
    lib_raw.output_params_ptr()->user_qual = q;
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  // 3) Sibling entry points on the same processed state.
  consume_mem_image(lib_raw);
  {
    int err = 0;
    libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&err);
    if (thumb) LibRaw::dcraw_clear_mem(thumb);
  }

  // 4) Re-entrant use with other output params and an odd quality.
  lib_raw.output_params_ptr()->half_size = 1;
  lib_raw.output_params_ptr()->four_color_rgb = 1;
  lib_raw.output_params_ptr()->user_qual = odd_quals[(h >> 24) % n_odd];
  result = lib_raw.dcraw_process();
  if (result == LIBRAW_SUCCESS) {
    consume_mem_image(lib_raw);
  }

  lib_raw.recycle();
  return 0;
}