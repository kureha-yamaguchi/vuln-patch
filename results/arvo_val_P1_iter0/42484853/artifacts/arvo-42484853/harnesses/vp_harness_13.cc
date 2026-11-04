#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <string>
#include <libraw.h>

// Interpolation modes, driven correctly (the reference harness iterated
// sizeof(options) times over a 7-element array -> OOB read of the global.
// Here we drive the SAME parsed state through the real demosaic/process
// paths, plus sibling post-unpack entry points, to surface sibling faults.
static const int kModes[] = {0, 1, 2, 3, 4, 11, 12};
static const size_t kNumModes = sizeof(kModes) / sizeof(kModes[0]);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same input-size guard as the reference harness.
  if (size > 15000000) {
    return 0;
  }

  // Pick a mode selector from the input itself so mutations explore all
  // interpolation paths; the remainder is still the full raw payload.
  // Keep the bytes-to-API mapping identical to the reference harness:
  // (data, size) passed straight to open_buffer with no re-encoding.
  size_t mode_index = 0;
  if (size > 0) {
    mode_index = data[size - 1] % kNumModes;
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

  // Capture the "as parsed" dimensions before any processing.
  const unsigned raw_w = lib_raw.imgdata.sizes.width;
  const unsigned raw_h = lib_raw.imgdata.sizes.height;

  // Sibling entry point #1: raw2image builds the working image buffer
  // from the unpacked data along a different call path than dcraw_process.
  int r2i = lib_raw.raw2image();
  if (r2i == LIBRAW_SUCCESS) {
    // Oracle: raw2image must agree with the processed dimensions it just
    // allocated for. iwidth/iheight describe the buffer it filled; if they
    // are zero but the buffer pointer is non-null, something is inconsistent.
    const unsigned iw = lib_raw.imgdata.sizes.iwidth;
    const unsigned ih = lib_raw.imgdata.sizes.iheight;
    if (lib_raw.imgdata.image != nullptr && (iw == 0 || ih == 0)) {
      fprintf(stderr,
              "[oracle:raw2image-dims] non-null image buffer with zero "
              "iwidth/iheight (iw=%u ih=%u)\n",
              iw, ih);
      std::abort();
    }
    lib_raw.free_image();
  }

  // Drive the demosaic path with the fuzzer-selected mode first (anchors
  // the dcraw_process path the original PoC exercised).
  lib_raw.output_params_ptr()->user_qual = kModes[mode_index];
  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Metamorphic / consistency oracle on the processed image: a correct
  // implementation never shrinks the stored dimensions to zero after a
  // successful process when the raw image had a real size, and the
  // post-processed buffer dimensions must be internally consistent.
  libraw_processed_image_t *img =
      lib_raw.dcraw_make_mem_image(&result);
  if (img != nullptr) {
    if (result == LIBRAW_SUCCESS) {
      // The declared data_size must match the geometry the library reports.
      // For bitmap images this is width*height*colors*(bits/8).
      if (img->type == LIBRAW_IMAGE_BITMAP) {
        unsigned bytes_per_sample = img->bits / 8;
        unsigned long long expected =
            (unsigned long long)img->width * img->height *
            img->colors * bytes_per_sample;
        if (bytes_per_sample != 0 && img->colors != 0 &&
            img->width != 0 && img->height != 0 &&
            expected != img->data_size) {
          fprintf(stderr,
                  "[oracle:mem-image-size] declared data_size=%u disagrees "
                  "with geometry %ux%u x%u colors x%u bits (expected=%llu)\n",
                  img->data_size, img->width, img->height, img->colors,
                  img->bits, expected);
          std::abort();
        }
      }
    }
    lib_raw.dcraw_clear_mem(img);
  }

  // Idempotence-ish exploration: re-running dcraw_process across the other
  // interpolation modes on the already-processed state must not corrupt
  // memory. This walks every valid user_qual value (the root cause was
  // feeding garbage user_qual values via an OOB array read; here we feed
  // each *valid* value deliberately to see if any path faults).
  for (size_t i = 0; i < kNumModes; ++i) {
    // recycle and re-process to reach each demosaic path cleanly
    lib_raw.recycle();
    if (lib_raw.open_buffer(
            const_cast<char *>(reinterpret_cast<const char *>(data)), size) !=
        LIBRAW_SUCCESS) {
      break;
    }
    if (lib_raw.unpack() != LIBRAW_SUCCESS) {
      break;
    }
    lib_raw.output_params_ptr()->user_qual = kModes[i];
    if (lib_raw.dcraw_process() != LIBRAW_SUCCESS) {
      continue;
    }

    // Dimensions must remain stable across interpolation choices: the
    // chosen demosaic algorithm must not change the source geometry.
    unsigned w = lib_raw.imgdata.sizes.width;
    unsigned h = lib_raw.imgdata.sizes.height;
    if (raw_w != 0 && raw_h != 0 && (w != raw_w || h != raw_h)) {
      fprintf(stderr,
              "[oracle:mode-dim-variance] mode %d changed source geometry "
              "from %ux%u to %ux%u\n",
              kModes[i], raw_w, raw_h, w, h);
      std::abort();
    }
  }

  return 0;
}