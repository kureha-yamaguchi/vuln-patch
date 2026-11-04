#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

// Root cause of the original crash: the processing loop iterated
// sizeof(options) (bytes) instead of the element count, so user_qual was fed
// out-of-range garbage. This harness iterates correctly, and also feeds one
// fuzzer-chosen, possibly invalid, user_qual value through dcraw_process to
// probe how the library handles out-of-range demosaic selectors. It also
// opens new routes: adjust_maximum, float conversion, get_mem_image_format
// and copy_mem_image. A cross-check between them acts as an oracle.

static void check_mem_image(LibRaw &lib_raw) {
  int w = 0, h = 0, c = 0, bps = 0;
  lib_raw.get_mem_image_format(&w, &h, &c, &bps);
  if (w <= 0 || h <= 0 || c <= 0 || bps <= 0) return;
  if (w > 20000 || h > 20000 || c > 4) return;

  size_t bytes_per_sample = (bps > 8) ? 2 : 1;
  size_t stride = (size_t)w * (size_t)c * bytes_per_sample;
  size_t total = stride * (size_t)h;
  if (total == 0 || total > (size_t)256 * 1024 * 1024) return;

  std::vector<unsigned char> buf(total);
  int rc = lib_raw.copy_mem_image(buf.data(), (int)stride, 0);
  if (rc != LIBRAW_SUCCESS) return;
  // Also exercise BGR ordering.
  lib_raw.copy_mem_image(buf.data(), (int)stride, 1);

  int err = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&err);
  if (img) {
    if (img->type == LIBRAW_IMAGE_BITMAP) {
      if ((int)img->width != w || (int)img->height != h ||
          (int)img->colors != c || (int)img->bits != bps) {
        fprintf(stderr,
                "[oracle:mem_image_format] get_mem_image_format=%dx%dx%d@%d "
                "but dcraw_make_mem_image=%dx%dx%d@%d\n",
                w, h, c, bps, (int)img->width, (int)img->height,
                (int)img->colors, (int)img->bits);
        std::abort();
      }
    }
    LibRaw::dcraw_clear_mem(img);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb
  if (size > 15000000 || size == 0) {
    return 0;
  }

  // Knobs derived from the tail byte (does not alter the bytes handed to
  // open_buffer, so the recorded PoC remains a valid seed).
  uint8_t knob = data[size - 1];
  int extra_qual = (int)(int8_t)(data[size > 1 ? size - 2 : 0]);

  LibRaw lib_raw;

  lib_raw.imgdata.params.half_size = (knob & 1) ? 1 : 0;
  lib_raw.imgdata.params.four_color_rgb = (knob & 2) ? 1 : 0;
  lib_raw.imgdata.params.output_bps = (knob & 4) ? 16 : 8;
  lib_raw.imgdata.params.adjust_maximum_thr = (knob & 8) ? 0.75f : 0.0f;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // New route: float raw handling and maximum adjustment.
  if (lib_raw.is_floating_point() && lib_raw.have_fpdata()) {
    lib_raw.convertFloatToInt();
  }
  lib_raw.adjust_maximum();
  (void)lib_raw.is_fuji_rotated();
  (void)lib_raw.error_count();

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb, Dht, AhdModified};
  const size_t n_options = sizeof(options) / sizeof(options[0]);

  // Same root cause, controlled: a possibly out-of-range user_qual first.
  lib_raw.output_params_ptr()->user_qual = extra_qual;
  result = lib_raw.dcraw_process();
  if (result == LIBRAW_SUCCESS) {
    check_mem_image(lib_raw);
  }

  for (size_t i = 0; i < n_options; i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
    if ((knob >> 4) == (uint8_t)(i & 0xF) || i == 0) {
      check_mem_image(lib_raw);
    }
  }

  return 0;
}