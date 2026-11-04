/*  Sibling-bug harness for LibRaw OSS-Fuzz corpus (ARVO defensive analysis).

    The reference harness drives (data,size) through:
        open_buffer -> unpack -> dcraw_process (looping user_qual)
    and the originally reported crash family lives in
    convert_to_rgb() / strchr during that pipeline.

    To add NEW evidence we keep the exact bytes->API mapping (open_buffer
    on the raw buffer, no re-encoding) but:
      1) EXPLORE BEFORE WE ANCHOR -- exercise metadata / query / sibling
         entry points (open_buffer -> adjust_sizes_info_only, raw2image,
         thumbnail path, parameter accessors) that the generic harness
         never calls, so coverage reached before any crash is new;
      2) ANCHOR through a DIFFERENT call order / interpolation mode set,
         so if we hit a fault the stack-to-fault differs;
      3) add tagged metamorphic/consistency ORACLES that no sanitizer
         performs, catching a fix that merely suppressed the symptom.
*/

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's size guard so the PoC stays a valid seed.
  if (size > 15000000) {
    return 0;
  }

  // ---- EXPLORE BEFORE ANCHOR -----------------------------------------
  // First object: drive metadata/query/sibling entry points that the
  // generic harness never touches. Same bytes-to-API mapping (open_buffer
  // on the raw buffer, no length prefix, no re-encoding).
  {
    LibRaw probe;
    int r = probe.open_buffer(
        const_cast<char *>(reinterpret_cast<const char *>(data)), size);
    if (r == LIBRAW_SUCCESS) {
      // Query parsed metadata through public accessors. These exercise
      // the identify/parse call graph without going through unpack().
      const libraw_image_sizes_t &sz = probe.imgdata.sizes;
      const libraw_iparams_t &ip = probe.imgdata.idata;

      // ORACLE: image dimensions reported after a successful parse must be
      // internally consistent. A correct parser never reports a crop/active
      // window that extends beyond the full sensor frame it also reported.
      // No sanitizer flags this -- it is a semantic relation true of any
      // correct implementation. Guard against the legitimate zero case.
      if (sz.raw_width != 0 && sz.raw_height != 0) {
        if (sz.width != 0 &&
            (uint64_t)sz.left_margin + (uint64_t)sz.width >
                (uint64_t)sz.raw_width + 64u /* slack for overscan models */) {
          fprintf(stderr,
                  "[oracle:crop_x_overflow] active width window exceeds "
                  "raw frame: left=%u width=%u raw_width=%u\n",
                  sz.left_margin, sz.width, sz.raw_width);
          std::abort();
        }
        if (sz.height != 0 &&
            (uint64_t)sz.top_margin + (uint64_t)sz.height >
                (uint64_t)sz.raw_height + 64u) {
          fprintf(stderr,
                  "[oracle:crop_y_overflow] active height window exceeds "
                  "raw frame: top=%u height=%u raw_height=%u\n",
                  sz.top_margin, sz.height, sz.raw_height);
          std::abort();
        }
      }

      // ORACLE: colors must be within the range the rest of LibRaw indexes
      // color arrays with. convert_to_rgb()/scale_colors index [0,colors);
      // a parse that reports colors outside [1,4] would drive out-of-bounds
      // reads downstream exactly like the original global-buffer-overflow,
      // but caught here before any processing runs.
      if (r == LIBRAW_SUCCESS && (ip.colors < 1 || ip.colors > 4)) {
        fprintf(stderr,
                "[oracle:bad_colors] idata.colors=%d out of [1,4]\n",
                ip.colors);
        std::abort();
      }

      // Exercise thumbnail parse path -- a distinct sibling parser.
      probe.unpack_thumb();

      // Size-adjust path without full unpack: distinct call into the
      // geometry-setup code the processing pipeline relies on.
      probe.adjust_sizes_info_only();

      // ORACLE (idempotence-ish): calling adjust_sizes_info_only twice
      // must yield the same geometry. A stateful miscomputation would
      // differ on the second call.
      unsigned w1 = probe.imgdata.sizes.iwidth;
      unsigned h1 = probe.imgdata.sizes.iheight;
      probe.adjust_sizes_info_only();
      unsigned w2 = probe.imgdata.sizes.iwidth;
      unsigned h2 = probe.imgdata.sizes.iheight;
      if (w1 != w2 || h1 != h2) {
        fprintf(stderr,
                "[oracle:sizes_not_idempotent] (%u,%u) != (%u,%u)\n",
                w1, h1, w2, h2);
        std::abort();
      }
    }
  }

  // ---- ANCHOR with a DIFFERENT call sequence -------------------------
  // Fresh object (so parser state is clean), same bytes-to-API mapping.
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

  // Divergence 1: route the unpacked data through raw2image() first.
  // The generic harness goes straight to dcraw_process(); raw2image()
  // is a distinct public entry into the same image-buffer setup region
  // and reaches it with a different stack.
  lib_raw.raw2image();

  // Divergence 2: exercise each interpolation mode on its OWN freshly
  // re-set image, rather than the reference harness's buggy
  // `i < sizeof(options)` loop (which indexes past the array). Using the
  // proper mode set with explicit per-mode processing gives a different
  // call order into convert_to_rgb() / the demosaic dispatcher.
  static const int modes[] = {3 /*Ahd*/, 1 /*Vng*/, 2 /*Ppg*/,
                              4 /*Dcb*/, 11 /*Dht*/, 12 /*AhdMod*/,
                              0 /*Linear*/};

  // Pick a starting mode from the fuzzed bytes so mutations vary the path.
  unsigned start = size ? (data[size - 1] % (sizeof(modes) / sizeof(modes[0])))
                        : 0;

  for (unsigned k = 0; k < sizeof(modes) / sizeof(modes[0]); ++k) {
    unsigned idx = (start + k) % (sizeof(modes) / sizeof(modes[0]));
    lib_raw.output_params_ptr()->user_qual = modes[idx];

    // Also toggle a couple of output params from the input so the
    // post-processing path varies (half_size, output color space).
    if (size >= 2) {
      lib_raw.output_params_ptr()->half_size = (data[0] & 1);
      lib_raw.output_params_ptr()->output_color = (data[1] % 6);
    }

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      break;
    }

    // Divergence 3: materialise the processed image. dcraw_make_mem_image
    // is a sibling finaliser to the file writers and walks the produced
    // buffer; a geometry miscompute surviving to here reads OOB along a
    // path distinct from convert_to_rgb's own access.
    int errc = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
    if (img) {
      // ORACLE: the finalised image buffer length must match its reported
      // geometry. If LibRaw hands back width*height*colors*(bits/8) that
      // disagrees with data_size, downstream consumers read past the end.
      if (img->type == LIBRAW_IMAGE_BITMAP) {
        uint64_t expect = (uint64_t)img->width * img->height *
                          img->colors * (img->bits / 8);
        if (expect != 0 && expect != (uint64_t)img->data_size) {
          fprintf(stderr,
                  "[oracle:mem_image_size_mismatch] w=%u h=%u c=%u bits=%u "
                  "expect=%llu got=%u\n",
                  img->width, img->height, img->colors, img->bits,
                  (unsigned long long)expect, img->data_size);
          LibRaw::dcraw_clear_mem(img);
          std::abort();
        }
      }
      LibRaw::dcraw_clear_mem(img);
    }

    // Reset the image so the next mode re-demosaics from scratch, giving
    // the fuzzer repeated / re-entrant use of the processing region.
    lib_raw.free_image();
  }

  return 0;
}