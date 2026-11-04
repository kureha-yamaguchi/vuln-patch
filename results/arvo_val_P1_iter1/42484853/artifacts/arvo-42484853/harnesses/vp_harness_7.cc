/*  Sibling-bug harness for the LibRaw convert_to_rgb / dcraw_process
    root cause: the fuzzer that found the original global-buffer-overflow
    drove a TIFF/raw buffer through open_buffer -> unpack -> dcraw_process
    with various user_qual interpolation modes. The reference harness only
    sweeps user_qual. The same parsed state can be driven deeper through
    other post-processing entry points (color conversion, memory image
    extraction, thumbnail unpacking, and re-entrant unpack) which share
    the same under-sized output/color buffers — a sibling of the
    convert_to_rgb overflow. We explore those BEFORE anchoring the known
    dcraw_process path. */

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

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
  // Keep the reference harness's byte->API mapping exactly so the PoC
  // stays a valid seed.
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

  // ---- EXPLORE BEFORE ANCHOR -------------------------------------------
  // Drive sibling post-processing entry points that touch the same
  // color/output buffers that convert_to_rgb overruns, but via code paths
  // the reference harness never calls. On the vulnerable build the known
  // crash only happens once dcraw_process runs; these calls run first and
  // give new function coverage. On a fixed build the full harness runs.

  // Thumbnail path: separate unpacker, separate (and historically
  // mis-sized) buffers. Guarded so we don't report library-rejected input.
  {
    int tr = lib_raw.unpack_thumb();
    if (tr == LIBRAW_SUCCESS) {
      // dcraw_ppm_tiff_writer-less extraction of the processed thumbnail
      int errc = 0;
      libraw_processed_image_t *thumb =
          lib_raw.dcraw_make_mem_thumb(&errc);
      if (thumb) {
        LibRaw::dcraw_clear_mem(thumb);
      }
    }
  }

  // Re-entrant raw2image path: builds the internal image[] buffer whose
  // dimensions feed convert_to_rgb. Different entry into the touched
  // region than dcraw_process's internal call.
  {
    int ri = lib_raw.raw2image();
    if (ri == LIBRAW_SUCCESS) {
      // adjust_maximum / subtract_black touch the same per-pixel buffers
      lib_raw.adjust_sizes_info_only();
    }
  }

  // ---- METAMORPHIC / INVARIANT ORACLE ----------------------------------
  // After a successful unpack the advertised raw dimensions must be
  // self-consistent: the output image size that drives buffer allocation
  // in convert_to_rgb (iwidth*iheight) must not exceed the raw frame
  // (raw_width*raw_height). A violation here is exactly the kind of
  // mismatch that lets the color-conversion loop walk off its buffer,
  // and no sanitizer flags it until the overrun actually happens.
  {
    libraw_image_sizes_t &sz = lib_raw.imgdata.sizes;
    unsigned long long raw_pixels =
        (unsigned long long)sz.raw_width * (unsigned long long)sz.raw_height;
    unsigned long long out_pixels =
        (unsigned long long)sz.iwidth * (unsigned long long)sz.iheight;
    // Only assert when both are plausibly populated (non-zero) so we don't
    // fire on inputs the library effectively rejected.
    if (sz.iwidth != 0 && sz.iheight != 0 && raw_pixels != 0) {
      if (out_pixels > raw_pixels + (unsigned long long)sz.raw_width) {
        fprintf(stderr,
                "[oracle:size-mismatch] output pixels %llu exceed raw frame "
                "%llu (iw=%u ih=%u rw=%u rh=%u)\n",
                out_pixels, raw_pixels, sz.iwidth, sz.iheight, sz.raw_width,
                sz.raw_height);
        std::abort();
      }
    }
  }

  // ---- ANCHOR: reproduce the original crash path -----------------------
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb,    Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }

    // Deeper than the reference harness: materialise the processed image,
    // forcing the full color-conversion/output buffer to be realised for
    // each interpolation mode.
    int errc = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
    if (img) {
      // Cross-check that the produced image data length matches the
      // advertised geometry. A shortfall means the allocation and the
      // write-loop disagree about size — the signature of the overflow.
      unsigned long long expected =
          (unsigned long long)img->width * (unsigned long long)img->height *
          (unsigned long long)img->colors *
          (unsigned long long)(img->bits / 8);
      if (img->type == LIBRAW_IMAGE_BITMAP && expected != 0 &&
          img->data_size < expected) {
        fprintf(stderr,
                "[oracle:image-short] data_size=%u < expected=%llu "
                "(w=%u h=%u c=%u bits=%u)\n",
                img->data_size, expected, img->width, img->height, img->colors,
                img->bits);
        LibRaw::dcraw_clear_mem(img);
        std::abort();
      }
      LibRaw::dcraw_clear_mem(img);
    }
  }

  return 0;
}