#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// This harness anchors on the reference byte-to-API mapping (open_buffer on the
// raw (data,size) buffer, then unpack), which makes the recorded PoC a valid
// seed. It then diverges by driving the same parsed state through PUBLIC entry
// points the accepted harnesses do not call -- the dcraw_ppm_tiff_writer /
// dcraw_thumb_writer file-output path, dcraw_process with a set of
// user-controlled output_params that were never exercised, and the
// COLOR()/get_color_maximum postprocessing accessors -- opening a new route
// into the postprocessing region rather than re-finding the known crash.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (same gate as reference harness).
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // ANCHOR: identical byte-to-API mapping as the reference harness so the
  // recorded PoC remains a valid first seed.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Use a few leading bytes to steer the postprocessing options into
  // combinations the generic reference harness never produces.
  unsigned char sel = (size > 0) ? data[0] : 0;

  libraw_output_params_t *params = lib_raw.output_params_ptr();
  if (params) {
    params->user_qual = (sel & 1) ? 3 : 0;      // AHD vs linear
    params->half_size = (sel >> 1) & 1;
    params->four_color_rgb = (sel >> 2) & 1;
    params->use_camera_wb = (sel >> 3) & 1;
    params->use_auto_wb = (sel >> 4) & 1;
    params->output_bps = ((sel >> 5) & 1) ? 16 : 8;
    params->output_color = (sel >> 6) & 3;      // 0..3 colorspaces
    params->no_auto_bright = (sel >> 7) & 1;
  }

  // Exercise the full postprocessing pipeline.
  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    // Even on failure, probe accessor functions the other harnesses do not use.
    (void)lib_raw.get_color_maximum();
    return 0;
  }

  // NEW ROUTE: postprocessing accessors / color queries not called by any
  // accepted harness.
  (void)lib_raw.get_color_maximum();
  for (int row = 0; row < 2; ++row) {
    for (int col = 0; col < 2; ++col) {
      (void)lib_raw.COLOR(row, col);
    }
  }

  // NEW ROUTE: the file-writer entry points dcraw_ppm_tiff_writer and
  // dcraw_thumb_writer. These are public API surfaces no accepted harness
  // touches; they serialize the processed image/thumbnail and walk the
  // postprocessing buffers along a different code path.
  const char *ppm_name = "/tmp/libraw_fuzz_out.ppm";
  (void)lib_raw.dcraw_ppm_tiff_writer(ppm_name);

  // Also exercise the thumbnail extraction + writer path.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    const char *thumb_name = "/tmp/libraw_fuzz_out.thumb";
    (void)lib_raw.dcraw_thumb_writer(thumb_name);
  }

  lib_raw.recycle();
  return 0;
}