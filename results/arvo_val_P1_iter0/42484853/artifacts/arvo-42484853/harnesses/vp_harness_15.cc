#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <libraw.h>

// Explore the SAME parsed state (open_buffer on raw PoC bytes) but through
// different entry points / call orders than the reference harness, and add
// oracles that no sanitizer performs. We deliberately avoid the buggy
// `sizeof(options)` loop so we don't re-find the original overflow.

static void run_oracles(LibRaw &lib_raw) {
  // Metadata invariants after a successful unpack(). These relations must
  // hold for ANY correct implementation; if the library reports them
  // inconsistently we flag it (a wrong-output bug no sanitizer catches).
  const libraw_image_sizes_t &s = lib_raw.imgdata.sizes;

  // Oracle 1: the active/visible image area cannot exceed the full raw area.
  if (s.raw_width > 0 && s.raw_height > 0) {
    if ((unsigned)s.width > (unsigned)s.raw_width ||
        (unsigned)s.height > (unsigned)s.raw_height) {
      fprintf(stderr,
              "[oracle:active_exceeds_raw] visible %ux%u > raw %ux%u\n",
              (unsigned)s.width, (unsigned)s.height,
              (unsigned)s.raw_width, (unsigned)s.raw_height);
      std::abort();
    }
  }

  // Oracle 2: crop origin plus visible size must fit inside raw dimensions.
  if (s.raw_width > 0 && s.raw_height > 0 && s.width > 0 && s.height > 0) {
    unsigned long long right = (unsigned long long)s.left_margin + s.width;
    unsigned long long bottom = (unsigned long long)s.top_margin + s.height;
    if (right > (unsigned long long)s.raw_width ||
        bottom > (unsigned long long)s.raw_height) {
      fprintf(stderr,
              "[oracle:crop_out_of_bounds] margins(%u,%u)+size(%u,%u) "
              "escape raw %ux%u\n",
              (unsigned)s.left_margin, (unsigned)s.top_margin,
              (unsigned)s.width, (unsigned)s.height,
              (unsigned)s.raw_width, (unsigned)s.raw_height);
      std::abort();
    }
  }

  // Oracle 3: colors channel count must be sane (1..4 for real sensors).
  int colors = lib_raw.imgdata.idata.colors;
  if (colors < 0 || colors > 4) {
    fprintf(stderr, "[oracle:bad_colors] idata.colors=%d\n", colors);
    std::abort();
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bounds + byte mapping so the PoC is a valid
  // seed: raw bytes handed straight to open_buffer, no length prefix.
  if (size > 15000000) {
    return 0;
  }

  // Use a couple of leading bytes (that the TIFF/CR header tolerates as part
  // of the stream when consumed) only to steer which alternate path we take;
  // we do NOT re-encode the payload — the whole (data,size) still goes to
  // open_buffer unchanged.
  uint8_t mode = size ? data[0] : 0;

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

  // Run metadata oracles on the freshly-unpacked state.
  run_oracles(lib_raw);

  // Diverge from the reference harness: instead of its buggy
  // `for (i < sizeof(options))` loop, we drive the parsed state through a
  // single, bounds-correct interpolation and then through SIBLING entry
  // points the reference never calls: raw2image, dcraw_make_mem_image,
  // and the thumbnail path. These share the touched call graph but reach
  // the fault region along different stacks.

  // Pick exactly ONE interpolation quality, in-bounds, chosen by the input.
  static const int kQual[] = {0, 1, 2, 3, 4, 11, 12};
  lib_raw.output_params_ptr()->user_qual =
      kQual[mode % (sizeof(kQual) / sizeof(kQual[0]))];

  // Path A: raw2image (unpacks raw samples into the image buffer directly).
  if (lib_raw.raw2image() == LIBRAW_SUCCESS) {
    // Re-run oracles: raw2image must not have corrupted the size metadata.
    run_oracles(lib_raw);
  }

  // Path B: full dcraw_process (the mode the original crash used, but called
  // exactly once with a valid quality — so any fault here is a sibling, not
  // the sizeof() overflow).
  result = lib_raw.dcraw_process();
  if (result == LIBRAW_SUCCESS) {
    // Path C: in-memory image writer — a distinct consumer of processed data.
    int errc = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
    if (img) {
      // Oracle 4: declared data_size must match width*height*colors*(bits/8).
      if (img->type == LIBRAW_IMAGE_BITMAP) {
        unsigned long long expect =
            (unsigned long long)img->width * img->height * img->colors *
            (img->bits / 8);
        if (expect != 0 && img->data_size != 0 &&
            (unsigned long long)img->data_size != expect) {
          fprintf(stderr,
                  "[oracle:mem_image_size_mismatch] declared=%u computed=%llu "
                  "(%ux%u x%u @%u bits)\n",
                  img->data_size, expect, img->width, img->height,
                  img->colors, img->bits);
          LibRaw::dcraw_clear_mem(img);
          std::abort();
        }
      }
      LibRaw::dcraw_clear_mem(img);
    }

    // Path D: thumbnail extraction — another sibling consumer of parsed state.
    if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
      int terrc = 0;
      libraw_processed_image_t *thumb =
          lib_raw.dcraw_make_mem_thumb(&terrc);
      if (thumb) {
        LibRaw::dcraw_clear_mem(thumb);
      }
    }
  }

  // Path E: idempotence-ish re-entrancy check. recycle() then re-open the
  // same buffer must reproduce identical top-level dimensions. A disagreement
  // is a state-leak bug no sanitizer reports.
  {
    unsigned w0 = lib_raw.imgdata.sizes.raw_width;
    unsigned h0 = lib_raw.imgdata.sizes.raw_height;

    lib_raw.recycle();

    LibRaw lib_raw2;
    if (lib_raw2.open_buffer(
            const_cast<char *>(reinterpret_cast<const char *>(data)), size) ==
            LIBRAW_SUCCESS &&
        lib_raw2.unpack() == LIBRAW_SUCCESS) {
      unsigned w1 = lib_raw2.imgdata.sizes.raw_width;
      unsigned h1 = lib_raw2.imgdata.sizes.raw_height;
      if (w0 != w1 || h0 != h1) {
        fprintf(stderr,
                "[oracle:nondeterministic_dims] first %ux%u != second %ux%u\n",
                w0, h0, w1, h1);
        std::abort();
      }
    }
  }

  return 0;
}