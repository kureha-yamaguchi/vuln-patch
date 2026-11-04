#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

// Interpolation modes exercised by the reference harness. The reference
// harness iterated with `i < sizeof(options)` (bytes, not elements), reading
// past this table. Here the element count is used, and the same parsed state
// is driven through extra public API routes:
//   raw2image_ex, subtract_black, adjust_maximum, get_mem_image_format,
//   copy_mem_image, error_count, free_image, recycle.
static const int kQualOptions[] = {0, 1, 2, 3, 4, 11, 12};
static const size_t kNumQual = sizeof(kQualOptions) / sizeof(kQualOptions[0]);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000 || size < 16) return 0;

  // Derive option bits from the input without altering the buffer mapping.
  uint32_t h = 2166136261u;
  for (size_t i = 0; i < size; i += (size / 64) + 1) {
    h ^= data[i];
    h *= 16777619u;
  }

  LibRaw lib_raw;
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) return 0;

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) return 0;

  // New route: explicit raw2image_ex / subtract_black / adjust_maximum before
  // processing.
  lib_raw.imgdata.params.adjust_maximum_thr = (h & 1) ? 0.75f : 0.0f;
  if (lib_raw.raw2image_ex((h >> 1) & 1) == LIBRAW_SUCCESS) {
    lib_raw.subtract_black();
    lib_raw.adjust_maximum();
  }
  (void)lib_raw.error_count();
  lib_raw.free_image();

  for (size_t i = 0; i < kNumQual; i++) {
    uint32_t bits = h >> (i * 3);
    libraw_output_params_t *p = lib_raw.output_params_ptr();
    p->user_qual = kQualOptions[i];
    p->half_size = (bits & 1);
    p->four_color_rgb = (bits >> 1) & 1;
    p->use_camera_wb = (bits >> 2) & 1;
    p->output_bps = ((h >> (i + 7)) & 1) ? 16 : 8;
    p->output_color = (int)((h >> (i + 3)) % 9);  // 0..8 valid spaces
    p->no_auto_bright = (h >> (i + 11)) & 1;

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) return 0;

    int w = 0, hgt = 0, colors = 0, bps = 0;
    lib_raw.get_mem_image_format(&w, &hgt, &colors, &bps);
    if (w <= 0 || hgt <= 0 || colors <= 0 || bps <= 0) continue;

    size_t stride = (size_t)w * (size_t)colors * (size_t)bps / 8;
    size_t total = stride * (size_t)hgt;
    if (total == 0 || total > (size_t)128 * 1024 * 1024) continue;

    std::vector<unsigned char> buf(total);
    int cr = lib_raw.copy_mem_image(buf.data(), (int)stride, 0);
    if (cr != LIBRAW_SUCCESS) continue;

    int err = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&err);
    if (!img) continue;

    if (img->width != (unsigned)w || img->height != (unsigned)hgt ||
        img->colors != colors || img->bits != bps) {
      fprintf(stderr,
              "[oracle:mem_format] get_mem_image_format %dx%dx%d@%d vs "
              "make_mem_image %ux%ux%d@%d\n",
              w, hgt, colors, bps, img->width, img->height, img->colors,
              img->bits);
      LibRaw::dcraw_clear_mem(img);
      std::abort();
    }
    if (img->data_size == total && memcmp(img->data, buf.data(), total) != 0) {
      fprintf(stderr,
              "[oracle:copy_vs_make] copy_mem_image data differs from "
              "dcraw_make_mem_image\n");
      LibRaw::dcraw_clear_mem(img);
      std::abort();
    }
    LibRaw::dcraw_clear_mem(img);
  }

  lib_raw.recycle();
  return 0;
}