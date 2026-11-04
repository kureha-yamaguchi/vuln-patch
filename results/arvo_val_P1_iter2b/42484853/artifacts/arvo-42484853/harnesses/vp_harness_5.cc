#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (same gate as the reference harness)
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // Anchor: same bytes-to-API mapping as the reference harness.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- NEW ROUTE: drive the parsed/unpacked state through entry points
  // that no accepted harness exercises, before reaching the deeper
  // dcraw_process path. ----

  // thumbOK() inspects the thumbnail metadata parsed from the buffer.
  int tok = lib_raw.thumbOK();
  (void)tok;

  // raw2image_ex does the de-Bayer layout from the raw data; the "true"
  // substract flag drives an extra black-subtraction code path.
  result = lib_raw.raw2image_ex(/*do_subtract_black=*/1);
  if (result != LIBRAW_SUCCESS) {
    // Even on failure, keep probing other option paths below where safe.
    return 0;
  }

  // subtract_black() operates over the image planes just built.
  lib_raw.subtract_black();

  // Exercise COLOR() across a span of the sensor geometry derived from the
  // parsed sizes. This reads the color filter array mapping that was set up
  // from the file. Oracle: COLOR must always return a valid channel index.
  int rows = lib_raw.imgdata.sizes.iheight;
  int cols = lib_raw.imgdata.sizes.iwidth;
  if (rows > 0 && cols > 0) {
    int sr = rows > 8 ? rows / 8 : 1;
    int sc = cols > 8 ? cols / 8 : 1;
    for (int r = 0; r < rows; r += sr) {
      for (int c = 0; c < cols; c += sc) {
        int ch = lib_raw.COLOR(r, c);
        if (ch < 0 || ch > 3) {
          fprintf(stderr,
                  "[oracle:color-range] COLOR(%d,%d)=%d out of [0,3]\n", r, c,
                  ch);
          std::abort();
        }
      }
    }
  }

  // Now reach the deeper rendering path the reference harness uses, so the
  // anchored crash site is still reachable on the vulnerable build, but via
  // state already pushed through the new route above.
  lib_raw.output_params_ptr()->user_qual = 3; // AHD
  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Build an in-memory image and sanity-check its reported geometry against
  // the color plane count. Any correct implementation reports a consistent
  // (width*height*colors) sized buffer.
  int errcode = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errcode);
  if (img) {
    if (img->type == LIBRAW_IMAGE_BITMAP) {
      size_t expect = (size_t)img->width * (size_t)img->height *
                      (size_t)img->colors * ((size_t)img->bits / 8);
      if (expect != 0 && img->data_size != expect) {
        fprintf(stderr,
                "[oracle:mem-image-size] data_size=%u expected=%zu "
                "(w=%u h=%u c=%u bits=%u)\n",
                img->data_size, expect, img->width, img->height, img->colors,
                img->bits);
        std::abort();
      }
    }
    lib_raw.dcraw_clear_mem(img);
  }

  return 0;
}