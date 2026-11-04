#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <string>
#include <libraw.h>

// Valid interpolation quality options (the CORRECT set the reference harness
// meant to iterate over, before its sizeof() bug walked off the end).
static const int kQualities[] = {0, 1, 2, 3, 4, 11, 12};
static const size_t kNumQualities = sizeof(kQualities) / sizeof(kQualities[0]);

// Derive a small selector from the input tail without disturbing the parse of
// the header (which is what the PoC drives via open_buffer).
static unsigned pick(const uint8_t *data, size_t size, unsigned salt) {
  unsigned v = salt * 2654435761u;
  if (size) v ^= data[size - 1] + salt * 131u;
  return v;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // SAME bytes-to-API mapping as the reference harness: raw buffer, no prefix.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Choose exactly ONE valid quality per run (driven by the fuzzer), so we
  // exercise each post-processing path in isolation rather than re-running
  // dcraw_process 28 times. This diverges from the reference harness's buggy
  // loop and lets mutations steer into every interpolation backend.
  unsigned sel = pick(data, size, 0x9e37u);
  int qual = kQualities[sel % kNumQualities];

  lib_raw.output_params_ptr()->user_qual = qual;

  // Vary a couple of other output params that reshape the processing path,
  // again selected by the fuzzed input. These are all legal values.
  lib_raw.output_params_ptr()->output_bps =
      (pick(data, size, 0x51u) & 1u) ? 16 : 8;
  lib_raw.output_params_ptr()->half_size = (pick(data, size, 0x77u) & 1u);
  lib_raw.output_params_ptr()->four_color_rgb =
      (pick(data, size, 0x13u) & 1u);
  lib_raw.output_params_ptr()->use_camera_wb =
      (pick(data, size, 0x29u) & 1u);

  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- Sibling entry point #1: make_mem_image ----
  // Reach the memory-image materialization path the reference harness never
  // touches. This exercises the same post-unpack buffers along a different
  // call route into the touched region.
  int mem_err = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&mem_err);
  if (img) {
    // Oracle: the processed image's declared buffer size must be consistent
    // with its geometry. No sanitizer checks this invariant; a wrong-output
    // bug (miscomputed dimensions vs. allocated size) would slip past ASan
    // silently. We only assert a relation true of ANY correct implementation.
    if (img->type == LIBRAW_IMAGE_BITMAP) {
      unsigned expected =
          (unsigned)img->width * (unsigned)img->height *
          (unsigned)img->colors * ((unsigned)img->bits / 8u);
      if (img->width && img->height && img->colors && img->bits &&
          img->data_size != expected) {
        fprintf(stderr,
                "[oracle:memimg-size] data_size=%u but w*h*c*(bits/8)=%u "
                "(w=%u h=%u c=%u bits=%u)\n",
                img->data_size, expected, img->width, img->height,
                img->colors, img->bits);
        std::abort();
      }
      // Touch the first and last declared bytes: if data_size lies about the
      // real allocation, ASan catches the overflow here along this new path.
      if (img->data_size > 0) {
        volatile uint8_t first = img->data[0];
        volatile uint8_t last = img->data[img->data_size - 1];
        (void)first;
        (void)last;
      }
    }
    lib_raw.dcraw_clear_mem(img);
  }

  // ---- Sibling entry point #2: thumbnail extraction ----
  // Another distinct route through the parsed-state-dependent code.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    int thumb_err = 0;
    libraw_processed_image_t *th = lib_raw.dcraw_make_mem_thumb(&thumb_err);
    if (th) {
      if (th->type == LIBRAW_IMAGE_BITMAP && th->data_size > 0) {
        unsigned expected =
            (unsigned)th->width * (unsigned)th->height *
            (unsigned)th->colors * ((unsigned)th->bits / 8u);
        if (th->width && th->height && th->colors && th->bits &&
            th->data_size != expected) {
          fprintf(stderr,
                  "[oracle:thumb-size] data_size=%u but geometry implies %u\n",
                  th->data_size, expected);
          std::abort();
        }
        volatile uint8_t t0 = th->data[0];
        volatile uint8_t tN = th->data[th->data_size - 1];
        (void)t0;
        (void)tN;
      }
      lib_raw.dcraw_clear_mem(th);
    }
  }

  // ---- Metamorphic check: idempotence of a second dcraw_process ----
  // Re-running dcraw_process after recycle on the same parsed state with the
  // same params must succeed again or fail cleanly; it must never corrupt the
  // image geometry. We compare declared image dimensions across two runs.
  libraw_processed_image_t *img2 = nullptr;
  {
    unsigned w1 = lib_raw.imgdata.sizes.iwidth;
    unsigned h1 = lib_raw.imgdata.sizes.iheight;

    int rr = lib_raw.dcraw_process();
    if (rr == LIBRAW_SUCCESS) {
      unsigned w2 = lib_raw.imgdata.sizes.iwidth;
      unsigned h2 = lib_raw.imgdata.sizes.iheight;
      // Processing the already-processed state must not change the logical
      // output geometry for a fixed set of params.
      if ((w1 && h1) && (w1 != w2 || h1 != h2)) {
        fprintf(stderr,
                "[oracle:idempotence] geometry changed on re-process: "
                "%ux%u -> %ux%u\n",
                w1, h1, w2, h2);
        std::abort();
      }
      int e = 0;
      img2 = lib_raw.dcraw_make_mem_image(&e);
      if (img2) lib_raw.dcraw_clear_mem(img2);
    }
  }

  return 0;
}