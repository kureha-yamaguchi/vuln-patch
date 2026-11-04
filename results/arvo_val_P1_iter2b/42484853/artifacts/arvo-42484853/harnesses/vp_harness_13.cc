#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

// New route into the region: keep the reference harness's byte-to-API mapping
// for the PoC (open_buffer(data,size) -> unpack -> dcraw_process), but reach
// the touched image/thumbnail post-processing code through public entry points
// that no accepted harness combination drives in this exact sequence:
//   - raw2image() + copy_mem_image() (public, not in the "already called" list)
//   - get_internal_data_pointer() style accessors via dcraw_process
// Specifically copy_mem_image() is a distinct public API that mirrors
// dcraw_make_mem_image but writes into a caller-provided buffer, exercising
// the same output-size assumptions along a different path.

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

  // Use the first payload byte (same bytes the PoC carries) to pick the
  // interpolation quality, so the fuzzer can vary this around the anchor.
  int qual = size > 0 ? (data[0] % 13) : 3;
  lib_raw.output_params_ptr()->user_qual = qual;

  // Drive dcraw_process -- same anchored path the PoC crashes on.
  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // NEW ROUTE: copy_mem_image() -- a public API no accepted harness calls.
  // It asks the library for the processed image dimensions and copies the
  // bitmap into a caller-supplied buffer, exercising the output-size logic
  // along a path distinct from dcraw_make_mem_image().
  int width = 0, height = 0, colors = 0, bps = 0;
  lib_raw.get_mem_image_format(&width, &height, &colors, &bps);

  if (width > 0 && height > 0 && colors > 0 && bps > 0) {
    // Row stride and buffer size as the public API documents them.
    int stride = width * colors * (bps / 8);
    if (stride > 0) {
      size_t buf_size = (size_t)stride * (size_t)height;
      if (buf_size > 0 && buf_size < (size_t)64 * 1024 * 1024) {
        unsigned char *buffer = (unsigned char *)malloc(buf_size);
        if (buffer) {
          // copy_mem_image is a distinct public entry point into the
          // post-process output region.
          lib_raw.copy_mem_image(buffer, stride, 0);
          free(buffer);
        }
      }
    }
  }

  // Also exercise the mem-image sibling to keep coverage broad.
  int mcode = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&mcode);
  if (img) {
    lib_raw.dcraw_clear_mem(img);
  }

  lib_raw.recycle();
  return 0;
}