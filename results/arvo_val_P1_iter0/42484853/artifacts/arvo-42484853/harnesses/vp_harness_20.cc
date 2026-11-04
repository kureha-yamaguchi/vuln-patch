#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libraw.h>

// Explore the same parsed state through sibling entry points and processing
// modes that the reference harness never drives, with correctly-bounded loops.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // SAME bytes-to-API mapping as the reference harness: raw buffer, no reencode.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Interrogate metadata before unpack: sibling path exercising the header
  // parsing results that dcraw_process depends on.
  const libraw_image_sizes_t &sz = lib_raw.imgdata.sizes;

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Oracle: after a successful unpack, declared dimensions must be sane and
  // self-consistent. A correct implementation never reports a cropped output
  // window larger than the full sensor, nor a zero/negative canvas it then
  // tries to interpolate over. Sanitizers do not check this relation.
  if (sz.width > sz.raw_width + 1 || sz.height > sz.raw_height + 1) {
    fprintf(stderr,
            "[oracle:dims] output %ux%u exceeds raw %ux%u after unpack\n",
            sz.width, sz.height, sz.raw_width, sz.raw_height);
    std::abort();
  }

  // Correctly-bounded interpolation sweep (the reference harness's bug was the
  // broken loop bound; here we exercise the full legal set of modes properly,
  // so any crash is a genuine sibling in dcraw_process, not the known one).
  const int options[] = {0, 1, 2, 3, 4, 11, 12};
  const size_t n_options = sizeof(options) / sizeof(options[0]);

  for (size_t i = 0; i < n_options; ++i) {
    lib_raw.imgdata.params.user_qual = options[i];

    // Vary a second processing knob off the fuzzed bytes to reach more of the
    // post-processing call graph (half_size / four_color / highlight modes).
    if (size > 0) {
      lib_raw.imgdata.params.half_size = (data[0] & 1);
      lib_raw.imgdata.params.four_color_rgb = (data[0] >> 1) & 1;
      lib_raw.imgdata.params.highlight = (data[0] >> 2) & 3;
    }

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      break;
    }

    // Sibling entry point: realize the processed image in memory. This drives
    // dcraw_make_mem_image / the output writer path that the reference harness
    // never calls.
    int errc = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
    if (img) {
      // Oracle: the byte size the library reports must match the geometry it
      // reports, for any correct implementation.
      if (img->type == LIBRAW_IMAGE_BITMAP) {
        unsigned long long expected =
            (unsigned long long)img->width * img->height *
            img->colors * ((img->bits + 7) / 8);
        if (expected != img->data_size) {
          fprintf(stderr,
                  "[oracle:memsize] declared %u bytes != geometry %llu "
                  "(%ux%u x%u x%ubit)\n",
                  img->data_size, expected, img->width, img->height,
                  img->colors, img->bits);
          lib_raw.dcraw_clear_mem(img);
          std::abort();
        }
      }
      lib_raw.dcraw_clear_mem(img);
    }

    // Re-entrant reset so the next mode runs from a clean post-unpack state.
    lib_raw.recycle();
    if (lib_raw.open_buffer(
            const_cast<char *>(reinterpret_cast<const char *>(data)), size) !=
        LIBRAW_SUCCESS) {
      break;
    }
    if (lib_raw.unpack() != LIBRAW_SUCCESS) {
      break;
    }
  }

  return 0;
}