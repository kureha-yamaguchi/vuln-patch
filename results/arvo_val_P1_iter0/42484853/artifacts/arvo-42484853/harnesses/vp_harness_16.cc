#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libraw.h>

// Interpolation modes recognised by dcraw_process (user_qual).
static const int kModes[] = {0, 1, 2, 3, 4, 11, 12};
static const size_t kNumModes = sizeof(kModes) / sizeof(kModes[0]);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's byte-to-API mapping so the recorded PoC
  // remains a valid seed: pass (data, size) straight into open_buffer.
  if (size > 15000000) {
    return 0;
  }

  // Use the low byte of the input to pick which processing mode / sibling
  // entry path we explore, so mutations of the PoC fan out across call orders.
  const unsigned selector = size ? data[size - 1] : 0;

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

  // ---- Oracle A: metadata self-consistency on the unpacked state ----
  // Any correct decoder must report image dimensions that bound the output
  // area it claims. raw_width/raw_height must be >= the active width/height.
  {
    const unsigned rw = lib_raw.imgdata.sizes.raw_width;
    const unsigned rh = lib_raw.imgdata.sizes.raw_height;
    const unsigned w = lib_raw.imgdata.sizes.width;
    const unsigned h = lib_raw.imgdata.sizes.height;
    // Only check when the library populated meaningful (non-zero) values.
    if (rw && rh && w && h) {
      if (w > rw || h > rh) {
        fprintf(stderr,
                "[oracle:dims] active image (%ux%u) exceeds raw frame (%ux%u)\n",
                w, h, rw, rh);
        std::abort();
      }
    }
  }

  // Pick a single processing mode from the input instead of re-running every
  // mode on the same state (the reference harness bails on the first failure
  // anyway). This drives a specific demosaic path chosen by the fuzzer.
  int mode = kModes[selector % kNumModes];
  lib_raw.output_params_ptr()->user_qual = mode;

  // Explore a sibling entry path the reference harness never exercises:
  // raw2image() builds the Bayer image buffer directly, a different route
  // into the same size-dependent allocation/indexing logic as dcraw_process.
  if (selector & 0x01) {
    int r2 = lib_raw.raw2image();
    if (r2 == LIBRAW_SUCCESS) {
      // free_image path, another sibling entry point.
      lib_raw.free_image();
    }
  }

  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- Oracle B: processed-image descriptor consistency ----
  // dcraw_make_mem_image is a public sibling entry that materialises the
  // processed image. Validate that the reported byte size matches its own
  // dimension/colour/bit-depth fields — a relation true of any correct
  // implementation, and a place a size bug would surface without crashing.
  {
    int err = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&err);
    if (img && err == LIBRAW_SUCCESS) {
      if (img->type == LIBRAW_IMAGE_BITMAP) {
        // data_size must equal width*height*colors*(bits/8).
        unsigned long long expected =
            (unsigned long long)img->width * img->height * img->colors *
            (img->bits / 8);
        if (img->bits != 0 && img->colors != 0 &&
            expected != (unsigned long long)img->data_size) {
          fprintf(stderr,
                  "[oracle:memimg] data_size=%u but w*h*c*(bits/8)=%llu "
                  "(w=%u h=%u c=%u bits=%u)\n",
                  img->data_size, expected, img->width, img->height,
                  img->colors, img->bits);
          lib_raw.dcraw_clear_mem(img);
          std::abort();
        }
      }
      lib_raw.dcraw_clear_mem(img);
    }
  }

  // ---- Oracle C: idempotence of the processing selection ----
  // Re-selecting the same mode and re-running must not succeed with a
  // different reported output geometry; the processed dimensions are a
  // deterministic function of the input + mode.
  {
    unsigned w1 = lib_raw.imgdata.sizes.iwidth;
    unsigned h1 = lib_raw.imgdata.sizes.iheight;

    lib_raw.output_params_ptr()->user_qual = mode;
    int r = lib_raw.dcraw_process();
    if (r == LIBRAW_SUCCESS) {
      unsigned w2 = lib_raw.imgdata.sizes.iwidth;
      unsigned h2 = lib_raw.imgdata.sizes.iheight;
      if ((w1 && h1) && (w1 != w2 || h1 != h2)) {
        fprintf(stderr,
                "[oracle:idem] reprocessing changed geometry (%ux%u -> %ux%u)\n",
                w1, h1, w2, h2);
        std::abort();
      }
    }
  }

  return 0;
}