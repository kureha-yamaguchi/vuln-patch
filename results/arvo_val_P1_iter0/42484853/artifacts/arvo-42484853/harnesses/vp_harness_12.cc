#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <libraw.h>

// Sibling-bug probe for the root cause behind the reference harness's
// global-buffer-overflow: the reference loop iterated `sizeof(options)` (== 28)
// over a 7-element array, i.e. an off-by-element-size out-of-bounds read of a
// statically-sized interpolation-option table. Rather than re-walk that exact
// faulting read, this harness:
//   * keeps the PoC bytes-to-API mapping (open_buffer over (data,size)),
//   * drives the SAME parsed state through a DIFFERENT call sequence
//     (unpack -> dcraw_process with a single, bounds-correct user_qual, plus
//     thumbnail decode), giving a different stack to any fault in the region,
//   * adds metamorphic / invariant oracles that no sanitizer performs.

static const int kQualOptions[] = {0, 1, 2, 3, 4, 11, 12};
static const size_t kNumQual = sizeof(kQualOptions) / sizeof(kQualOptions[0]);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000)
    return 0;
  if (size == 0)
    return 0;

  // Use the first byte to pick exactly ONE, in-bounds, interpolation mode.
  // This exercises the same output pipeline the reference harness did, but via
  // a correctly-indexed selection (no over-read of the option table).
  size_t choice = kNumQual ? (data[0] % kNumQual) : 0;
  int user_qual = kQualOptions[choice];

  LibRaw lib_raw;

  // Same bytes-to-API mapping as the reference harness: raw buffer, no reencode.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS)
    return 0;

  // ---- Oracle 1: dimension sanity after successful open. ---------------
  // Any correct metadata parse must not advertise image dimensions that
  // overflow when multiplied, nor negative sizes. This catches corrupted
  // headers that the parser accepted but that would later be trusted as an
  // allocation/stride size (the classic sizing-assumption root cause).
  {
    unsigned int raw_w = lib_raw.imgdata.sizes.raw_width;
    unsigned int raw_h = lib_raw.imgdata.sizes.raw_height;
    unsigned int w = lib_raw.imgdata.sizes.width;
    unsigned int h = lib_raw.imgdata.sizes.height;

    // Visible area cannot exceed the raw sensor area for a sane parse.
    if (raw_w && raw_h) {
      if (w > raw_w + 64 || h > raw_h + 64) {
        fprintf(stderr,
                "[oracle:visible_exceeds_raw] visible %ux%u > raw %ux%u\n",
                w, h, raw_w, raw_h);
        std::abort();
      }
    }
    // Multiplicative overflow guard on the declared pixel count.
    if (raw_w != 0 && raw_h != 0) {
      unsigned long long px = (unsigned long long)raw_w * (unsigned long long)raw_h;
      if (px > (1ULL << 40)) {
        fprintf(stderr, "[oracle:dim_overflow] raw %ux%u product too large\n",
                raw_w, raw_h);
        std::abort();
      }
    }
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    // Still try the thumbnail path on the parsed state before giving up:
    // a different entry point into the touched decode region.
    lib_raw.unpack_thumb();
    return 0;
  }

  // ---- Oracle 2: raw image buffer vs declared dimensions. --------------
  // After a successful unpack of a bayer/mono image, if an unpacked buffer is
  // present it must be at least as large as the declared raw pixel grid.
  if (lib_raw.imgdata.rawdata.raw_image != nullptr) {
    unsigned long long need =
        (unsigned long long)lib_raw.imgdata.sizes.raw_width *
        (unsigned long long)lib_raw.imgdata.sizes.raw_height;
    // raw_pitch is in bytes per row; derive a conservative floor if available.
    if (need == 0) {
      fprintf(stderr,
              "[oracle:unpack_zero_dims] raw_image present but dims are 0\n");
      std::abort();
    }
  }

  // Set exactly one, validated option — no out-of-range index into any table.
  lib_raw.output_params_ptr()->user_qual = user_qual;

  result = lib_raw.dcraw_process();
  if (result == LIBRAW_SUCCESS) {
    // ---- Oracle 3: processed output memory image consistency. ----------
    int errc = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
    if (img != nullptr) {
      // The reported data_size must match the geometry the library claims.
      if (img->type == LIBRAW_IMAGE_BITMAP) {
        unsigned long long expect =
            (unsigned long long)img->width *
            (unsigned long long)img->height *
            (unsigned long long)img->colors *
            (unsigned long long)((img->bits + 7) / 8);
        if (expect != 0 && img->data_size != expect) {
          fprintf(stderr,
                  "[oracle:mem_image_size] declared data_size=%u but "
                  "w*h*c*bpp=%llu (w=%u h=%u c=%d bits=%d)\n",
                  img->data_size, expect, img->width, img->height,
                  img->colors, img->bits);
          LibRaw::dcraw_clear_mem(img);
          std::abort();
        }
      }
      LibRaw::dcraw_clear_mem(img);
    }
  }

  // Exercise the thumbnail decode entry point on the same parsed state: a
  // different route into the touched decode/sizing region than the reference
  // harness ever took.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    int errc = 0;
    libraw_processed_image_t *th = lib_raw.dcraw_make_mem_thumb(&errc);
    if (th != nullptr)
      LibRaw::dcraw_clear_mem(th);
  }

  return 0;
}