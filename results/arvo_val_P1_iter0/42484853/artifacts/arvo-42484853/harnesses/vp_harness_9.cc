#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <string>
#include <libraw.h>

// Correctly-sized interpolation option set (the reference harness's bug was
// iterating sizeof(options) instead of the element count). We keep the same
// per-mode dcraw_process() exploration but index it correctly, so any fault we
// hit is a genuine sibling rather than the known off-by-count OOB read.
static const int kOptions[] = {0 /*Linear*/, 1 /*Vng*/, 2 /*Ppg*/,
                               3 /*Ahd*/,    4 /*Dcb*/, 11 /*Dht*/,
                               12 /*AhdModified*/};
static const size_t kNumOptions = sizeof(kOptions) / sizeof(kOptions[0]);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  // ---- Anchor: identical bytes->API mapping as the reference harness ----
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Oracle 1: metadata consistency after a successful open.
  // Any correct decoder that accepted the buffer must report non-negative
  // dimensions. A negative/absurd value here indicates corrupted parser state
  // (a sibling of the mis-sized access: reading a field the parser never
  // properly bounded).
  {
    const libraw_image_sizes_t &s = lib_raw.imgdata.sizes;
    if (s.raw_width < 0 || s.raw_height < 0 || s.width < 0 || s.height < 0) {
      fprintf(stderr,
              "[oracle:negative-dims] raw=%dx%d out=%dx%d after open_buffer\n",
              s.raw_width, s.raw_height, s.width, s.height);
      std::abort();
    }
    // Output dimensions must not exceed the raw frame dimensions (plus margins).
    if (s.raw_width > 0 && s.width > s.raw_width + (int)s.left_margin + 64) {
      fprintf(stderr,
              "[oracle:width-overflow] out width %d > raw width %d\n",
              s.width, s.raw_width);
      std::abort();
    }
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- Explore: different entry points the reference harness never calls ----

  // Path A: raw2image() builds the RGBG image buffer directly. This is a
  // sibling entry into the pixel-buffer sizing logic reached by dcraw_process
  // but via a different call. If sizes are inconsistent, this allocates/reads a
  // buffer sized from the same (possibly attacker-controlled) fields.
  int r2i = lib_raw.raw2image();
  if (r2i == LIBRAW_SUCCESS) {
    // Oracle 2: image buffer must exist and be consistent with reported size.
    const libraw_image_sizes_t &s = lib_raw.imgdata.sizes;
    if (lib_raw.imgdata.image != nullptr) {
      // iwidth*iheight is what raw2image() allocated; a zero area with a
      // non-null buffer, or vice versa, is an internal inconsistency.
      long area = (long)s.iwidth * (long)s.iheight;
      if (area <= 0) {
        fprintf(stderr,
                "[oracle:image-area] non-null image with area %ld (iw=%d ih=%d)\n",
                area, s.iwidth, s.iheight);
        std::abort();
      }
    }
    lib_raw.free_image();
  }

  // Path B: iterate the interpolation modes with a CORRECT index range, and
  // also re-run dcraw_process re-entrantly to probe state reset bugs. Each
  // iteration re-derives the output buffer; a sibling bug would surface as a
  // crash inside the correctly-indexed loop (different innermost frame than the
  // known options[] OOB read).
  for (size_t i = 0; i < kNumOptions; i++) {
    // Re-prepare image for each process attempt.
    if (lib_raw.raw2image() != LIBRAW_SUCCESS) {
      break;
    }

    lib_raw.output_params_ptr()->user_qual = kOptions[i];
    lib_raw.output_params_ptr()->half_size = (i & 1);  // vary buffer sizing

    int proc = lib_raw.dcraw_process();
    if (proc != LIBRAW_SUCCESS) {
      lib_raw.free_image();
      // One failure is fine; move on to try other modes on a fresh image.
      continue;
    }

    // Oracle 3: processed-image memory image must have sane geometry.
    int errcode = 0;
    libraw_processed_image_t *mem = lib_raw.dcraw_make_mem_image(&errcode);
    if (mem) {
      // colors*width*height*(bits/8) must equal the reported data_size, a
      // relation any correct packer must honour. A mismatch means the length
      // field disagrees with the geometry that sized the pixel copy — exactly
      // the class of bug behind the original over-read.
      if (mem->type == LIBRAW_IMAGE_BITMAP) {
        unsigned long expected =
            (unsigned long)mem->width * mem->height * mem->colors *
            (mem->bits / 8);
        if (expected != mem->data_size) {
          fprintf(stderr,
                  "[oracle:memimg-size] data_size=%u but w*h*c*bpp=%lu "
                  "(w=%u h=%u c=%u bits=%u)\n",
                  mem->data_size, expected, mem->width, mem->height,
                  mem->colors, mem->bits);
          LibRaw::dcraw_clear_mem(mem);
          lib_raw.free_image();
          std::abort();
        }
      }
      LibRaw::dcraw_clear_mem(mem);
    }

    lib_raw.free_image();
  }

  return 0;
}