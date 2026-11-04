#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

// Interpolation qualities understood by LibRaw's user_qual.
enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's size guard and byte->API mapping so the
  // recorded PoC remains a valid seed.
  if (size > 15000000) {
    return 0;
  }
  if (size == 0) {
    return 0;
  }

  // Use a couple of leading bytes to pick which post-processing route we
  // drive the parsed state through, then hand the WHOLE (data, size) buffer
  // to open_buffer exactly as the reference does (no re-encoding, no length
  // prefix). The fuzzer's mutations of the PoC vary everything downstream.
  const uint8_t route = data[0];
  const uint8_t qual_sel = data[1 < size ? 1 : 0];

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

  // Correctly-indexed set of interpolation qualities (the reference harness
  // walked this with sizeof(array) and ran off the end; here we index safely
  // and instead stress the real post-processing call paths below).
  const InterpolationOptions options[] = {
      Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
  const size_t num_options = sizeof(options) / sizeof(options[0]);

  // Pick one interpolation quality from the fuzzed input.
  int user_qual = static_cast<int>(options[qual_sel % num_options]);

  libraw_output_params_t *params = lib_raw.output_params_ptr();
  if (params) {
    params->user_qual = user_qual;

    // Let the fuzzed input toggle common post-processing knobs so we reach
    // the various interpolation / demosaic / color code paths that
    // dcraw_process dispatches into.
    params->half_size = (route & 0x01) ? 1 : 0;
    params->four_color_rgb = (route & 0x02) ? 1 : 0;
    params->use_camera_wb = (route & 0x04) ? 1 : 0;
    params->use_auto_wb = (route & 0x08) ? 1 : 0;
    params->no_interpolation = (route & 0x10) ? 1 : 0;
    params->output_bps = (route & 0x20) ? 16 : 8;
    params->output_color = (route >> 6) & 0x03; // 0..3
  }

  // Direct route into the demosaic / post-processing region: dcraw_process.
  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Sibling entry points that consume the same processed state through code
  // paths the reference harness never exercised. Route byte selects one so
  // different seeds/mutations fan out into different regions.
  switch (route & 0x03) {
    case 0: {
      int err = 0;
      libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&err);
      if (img) {
        // Touch the returned buffer so a bad size/pointer is caught.
        if (img->data && img->data_size > 0) {
          volatile unsigned char sink = img->data[0];
          (void)sink;
        }
        LibRaw::dcraw_clear_mem(img);
      }
      break;
    }
    case 1: {
      int err = 0;
      libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&err);
      if (thumb) {
        if (thumb->data && thumb->data_size > 0) {
          volatile unsigned char sink = thumb->data[0];
          (void)sink;
        }
        LibRaw::dcraw_clear_mem(thumb);
      }
      break;
    }
    case 2: {
      // Re-run processing after flipping a quality: re-entrant use of the
      // same parsed state exercises recycle/alloc reuse paths.
      if (params) {
        params->user_qual =
            static_cast<int>(options[(qual_sel + 1) % num_options]);
      }
      lib_raw.dcraw_process();
      break;
    }
    default: {
      // Unpack the thumbnail as a separate decode path on the same input.
      lib_raw.unpack_thumb();
      break;
    }
  }

  return 0;
}