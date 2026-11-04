#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

// The original crash comes from the reference harness. Its loop
// `i < sizeof(options)` indexes past the end of the interpolation table,
// so dcraw_process() ends up running with arbitrary, out-of-range
// user_qual values. This harness probes that root cause directly: it
// feeds dcraw_process() user_qual values outside the documented set.
// It also opens new routes (raw2image_ex, subtract_black, adjust_maximum,
// get_mem_image_format, copy_mem_image) and checks a consistency oracle
// between the two memory-image entry points.

static const int kQualities[] = {0, 1, 2, 3, 4, 11, 12,
                                 -1, 5, 6, 7, 10, 13, 255, -100, 0x7fffffff};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 15000000 || size < 4) {
    return 0;
  }

  // Parameters come from the tail bytes. The buffer itself is passed
  // unchanged, the same way the reference harness passes it.
  const uint8_t k0 = data[size - 1];
  const uint8_t k1 = data[size - 2];
  const uint8_t k2 = data[size - 3];

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char*>(reinterpret_cast<const char*>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // New route: populate image[] explicitly and post-process the black and
  // maximum levels before dcraw_process.
  if (k0 & 0x80) {
    if (lib_raw.raw2image_ex(k0 & 1) == LIBRAW_SUCCESS) {
      lib_raw.subtract_black();
      lib_raw.adjust_maximum();
    }
  }

  const size_t nq = sizeof(kQualities) / sizeof(kQualities[0]);
  const int iters = 1 + (k1 % 3);

  for (int i = 0; i < iters; i++) {
    size_t idx = (size_t)(k1 + i * 7 + k2) % nq;
    libraw_output_params_t* op = lib_raw.output_params_ptr();
    op->user_qual = kQualities[idx];
    op->half_size = (k2 >> i) & 1;
    op->four_color_rgb = (k0 >> 1) & 1;
    op->highlight = (k0 >> 2) & 7;
    op->med_passes = (k2 >> 4) & 3;

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }

    int w = 0, h = 0, c = 0, b = 0;
    lib_raw.get_mem_image_format(&w, &h, &c, &b);

    int err = 0;
    libraw_processed_image_t* img = lib_raw.dcraw_make_mem_image(&err);
    if (!img) {
      continue;
    }

    if (img->type == LIBRAW_IMAGE_BITMAP) {
      if (img->width != w || img->height != h || img->colors != c ||
          img->bits != b) {
        fprintf(stderr,
                "[oracle:mem_image_format] fmt %dx%dx%d@%d vs img %dx%dx%d@%d\n",
                w, h, c, b, img->width, img->height, img->colors, img->bits);
        std::abort();
      }

      if ((b == 8 || b == 16) && w > 0 && h > 0 && c > 0) {
        size_t stride = (size_t)w * (size_t)c * (size_t)(b / 8);
        size_t total = stride * (size_t)h;
        if (total == img->data_size && total > 0 && total < (size_t)1 << 28) {
          unsigned char* buf = (unsigned char*)malloc(total);
          if (buf) {
            int cr = lib_raw.copy_mem_image(buf, (int)stride, 0);
            if (cr == LIBRAW_SUCCESS && memcmp(buf, img->data, total) != 0) {
              fprintf(stderr,
                      "[oracle:copy_mem_image] copy differs from "
                      "dcraw_make_mem_image data\n");
              free(buf);
              LibRaw::dcraw_clear_mem(img);
              std::abort();
            }
            // Also exercise the BGR path.
            lib_raw.copy_mem_image(buf, (int)stride, 1);
            free(buf);
          }
        }
      }
    }

    LibRaw::dcraw_clear_mem(img);
  }

  return 0;
}