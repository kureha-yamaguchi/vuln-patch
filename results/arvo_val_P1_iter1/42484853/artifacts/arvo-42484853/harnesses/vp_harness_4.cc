/*  Sibling-bug harness for LibRaw dcraw_process / convert_to_rgb family.

    Anchors on the reference harness's byte mapping (open_buffer(data,size)),
    but explores a DIFFERENT path into the color/processing region than the
    generic loop that found the convert_to_rgb() global-buffer-overflow:
      - exercise metadata/size queries first (under-fuzzed accessors),
      - drive the sibling output path dcraw_make_mem_image() and the
        thumbnail path, which re-enter the same color handling with the
        parsed state,
      - vary processing params (half_size, no_interpolation, output_color,
        output_bps, use_camera_wb) so mutations of the PoC reach color
        conversion along call orders the reference harness never uses,
      - add a metamorphic oracle: the raw postprocessed image dimensions
        must not exceed the allocated buffer implied by colors*width*height.
*/

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000)
    return 0;
  if (size < 1)
    return 0;

  // Use a control byte carved from the END of the buffer so we don't disturb
  // the TIFF/RAW header that the PoC relies on at the front.
  uint8_t ctrl = data[size - 1];

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS)
    return 0;

  // ---- EXPLORE BEFORE ANCHOR ----
  // Touch under-fuzzed metadata/size accessors on the parsed object. These run
  // on the fixed build and expand function coverage; on the vulnerable build
  // they run before the crashing color-conversion call below.
  {
    volatile int w = lib_raw.imgdata.sizes.width;
    volatile int h = lib_raw.imgdata.sizes.height;
    volatile int rw = lib_raw.imgdata.sizes.raw_width;
    volatile int rh = lib_raw.imgdata.sizes.raw_height;
    volatile int colors = lib_raw.imgdata.idata.colors;
    (void)w; (void)h; (void)rw; (void)rh; (void)colors;
  }

  // Sibling parser/entry: thumbnail path re-uses parsed metadata and its own
  // color handling.  Guard its result so we don't treat benign failures as
  // bugs, but let it run for coverage.
  lib_raw.unpack_thumb();

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS)
    return 0;

  // Configure processing parameters driven by the fuzzer, steering the input
  // through color-conversion code along orders the reference harness never
  // takes (it only cycles user_qual).
  libraw_output_params_t *op = lib_raw.output_params_ptr();
  if (op) {
    op->user_qual      = (ctrl & 0x03);           // 0..3 interpolation
    op->half_size      = (ctrl >> 2) & 1;
    op->no_interpolation = (ctrl >> 3) & 1;
    op->use_camera_wb  = (ctrl >> 4) & 1;
    op->output_color   = (int)((ctrl >> 5) & 0x07); // 0..7 color spaces
    op->output_bps     = ((ctrl >> 6) & 1) ? 16 : 8;
    op->no_auto_bright = 1; // determinism
  }

  // ---- ANCHOR ----
  // The call that reaches convert_to_rgb() and friends. This is the region the
  // known crash lives in; here we arrive with a different params/state combo.
  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS)
    return 0;

  // ---- SIBLING OUTPUT PATH + METAMORPHIC ORACLE ----
  // dcraw_make_mem_image() hands back the postprocessed image; its reported
  // geometry must be internally consistent with its advertised data size.
  // Any correct implementation satisfies this; a mismatch means the buffer
  // sizing used by the color stage disagrees with the geometry it claims,
  // which is exactly the class of flaw behind the reported overflow.
  int errc = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
  if (img) {
    if (img->type == LIBRAW_IMAGE_BITMAP) {
      // Expected bytes = width * height * colors * (bits/8).
      // Use 64-bit math to detect overflow / undersizing.
      unsigned long long bytes_per_sample = (img->bits + 7) / 8;
      unsigned long long expected =
          (unsigned long long)img->width *
          (unsigned long long)img->height *
          (unsigned long long)img->colors *
          bytes_per_sample;

      if (img->colors == 0 || img->bits == 0) {
        fprintf(stderr,
                "[oracle:zero-geometry] bitmap with colors=%u bits=%u\n",
                (unsigned)img->colors, (unsigned)img->bits);
        lib_raw.dcraw_clear_mem(img);
        std::abort();
      }

      if ((unsigned long long)img->data_size < expected) {
        fprintf(stderr,
                "[oracle:undersized-buffer] data_size=%u < w*h*c*bps=%llu "
                "(w=%u h=%u c=%u bits=%u)\n",
                (unsigned)img->data_size, expected,
                (unsigned)img->width, (unsigned)img->height,
                (unsigned)img->colors, (unsigned)img->bits);
        lib_raw.dcraw_clear_mem(img);
        std::abort();
      }
    }
    lib_raw.dcraw_clear_mem(img);
  }

  return 0;
}