#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libraw.h>

// Sibling-bug harness around the LibRaw post-unpack processing region.
// Anchor: identical bytes->open_buffer mapping as the reference harness so the
// recorded PoC remains a valid seed. Explore: drive the SAME parsed state
// through the real post-processing API along different call orders / modes,
// and assert implementation-independent invariants the sanitizers can't see.

static const int kQuals[] = {0, 1, 2, 3, 4, 11, 12};  // Linear..AhdModified

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // Same bytes->API mapping as the reference harness. No re-encoding.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Choose a processing quality from a byte of the payload rather than the
  // bogus sizeof() loop in the reference harness. This reaches the SAME
  // demosaic/interpolation region but through a correctly-bounded index,
  // so a crash here is a genuinely different fault than the sizeof overflow.
  const int qual = kQuals[size ? (data[0] % (sizeof(kQuals) / sizeof(kQuals[0])))
                                : 0];

  libraw_output_params_t *params = lib_raw.output_params_ptr();
  if (!params) {
    return 0;
  }
  params->user_qual = qual;
  // Keep processing cheap but exercise the color/scaling paths.
  params->half_size = (size > 1 && (data[1] & 1)) ? 1 : 0;
  params->output_bps = (size > 2 && (data[2] & 1)) ? 16 : 8;

  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- Sibling entry point: make_mem_image instead of file writers. ----
  // This is a different call path into the processed-image region that the
  // reference harness never exercises.
  int errc = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
  if (img) {
    // Oracle: a successfully produced memory image must describe a buffer
    // whose declared size matches its geometry. Any correct implementation
    // guarantees this; a mismatch means an integer/size miscomputation that
    // no sanitizer would flag on a well-formed but inconsistent struct.
    if (img->type == LIBRAW_IMAGE_BITMAP) {
      unsigned bytes_per_sample = (img->bits + 7u) / 8u;
      unsigned long long expected =
          (unsigned long long)img->width * (unsigned long long)img->height *
          (unsigned long long)img->colors * (unsigned long long)bytes_per_sample;
      if (img->colors != 0 && img->bits != 0 &&
          expected != (unsigned long long)img->data_size) {
        fprintf(stderr,
                "[oracle:memimg_size] declared data_size=%u but "
                "w*h*c*bps=%llu (w=%u h=%u c=%u bits=%u)\n",
                img->data_size, expected, img->width, img->height,
                img->colors, img->bits);
        std::abort();
      }

      // Oracle: image dimensions must agree with the sizes LibRaw reports via
      // its own accessor. Divergent width/height between the two public views
      // of the same processed image indicates inconsistent state.
      int ow = 0, oh = 0, oc = 0, ob = 0;
      lib_raw.get_mem_image_format(&ow, &oh, &oc, &ob);
      if (ow > 0 && oh > 0 &&
          ((unsigned)ow != img->width || (unsigned)oh != img->height)) {
        fprintf(stderr,
                "[oracle:format_mismatch] get_mem_image_format=%dx%d vs "
                "mem_image=%ux%u\n",
                ow, oh, img->width, img->height);
        std::abort();
      }

      // Touch the whole declared buffer so an undersized allocation relative
      // to the declared data_size surfaces as a heap overflow READ here
      // (a different innermost frame than the reference sizeof() bug).
      volatile unsigned long long acc = 0;
      for (unsigned i = 0; i < img->data_size; ++i) {
        acc += img->data[i];
      }
      (void)acc;
    }
    LibRaw::dcraw_clear_mem(img);
  }

  // ---- Re-entrant use: run a second, different quality on the same object. ----
  // Exercises the processing region's reset/recompute path, a call order the
  // reference harness never performs.
  const int qual2 = kQuals[size > 3 ? (data[3] % (sizeof(kQuals) / sizeof(kQuals[0])))
                                     : 0];
  if (qual2 != qual) {
    params->user_qual = qual2;
    if (lib_raw.dcraw_process() == LIBRAW_SUCCESS) {
      int e2 = 0;
      libraw_processed_image_t *img2 = lib_raw.dcraw_make_mem_image(&e2);
      if (img2) {
        if (img2->type == LIBRAW_IMAGE_BITMAP && img2->data_size) {
          volatile unsigned long long acc2 = 0;
          for (unsigned i = 0; i < img2->data_size; ++i) {
            acc2 += img2->data[i];
          }
          (void)acc2;
        }
        LibRaw::dcraw_clear_mem(img2);
      }
    }
  }

  lib_raw.recycle();
  return 0;
}