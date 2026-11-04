#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libraw.h>

// Interpolation modes recognised by LibRaw's user_qual.
static const int kModes[] = {0 /*Linear*/, 1 /*Vng*/, 2 /*Ppg*/,
                             3 /*Ahd*/, 4 /*Dcb*/, 11 /*Dht*/, 12 /*AhdModified*/};
static const size_t kNumModes = sizeof(kModes) / sizeof(kModes[0]);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same size guard and bytes->API mapping as the reference harness: the PoC
  // seed stays valid because we pass (data,size) straight to open_buffer.
  if (size > 15000000)
    return 0;

  // Pick which interpolation mode to drive this run from the LAST byte, so the
  // fuzzer can explore every mode without disturbing the raw payload prefix
  // that open_buffer parses.  Falls back to Linear when no spare byte.
  int mode_sel = (size > 0) ? (data[size - 1] % (int)kNumModes) : 0;

  {
    LibRaw lib_raw;

    int result = lib_raw.open_buffer(
        const_cast<char *>(reinterpret_cast<const char *>(data)), size);
    if (result != LIBRAW_SUCCESS)
      return 0;

    result = lib_raw.unpack();
    if (result != LIBRAW_SUCCESS)
      return 0;

    // --- Sibling path: iterate modes with CORRECT bounds (element count, not
    // sizeof-bytes).  This re-drives the touched region (the mode loop) along a
    // path the buggy harness never took: it never advanced past index 6, and
    // never ran these modes in isolation.
    for (size_t i = 0; i < kNumModes; ++i) {
      LibRaw::libraw_data_t *lp = nullptr;
      (void)lp;

      lib_raw.output_params_ptr()->user_qual = kModes[i];

      // Also exercise half_size toggling for a couple of modes to vary the
      // output buffer sizing path (another way to stress the same geometry).
      lib_raw.output_params_ptr()->half_size = (int)(i & 1);

      result = lib_raw.dcraw_process();
      if (result != LIBRAW_SUCCESS)
        break;

      // Pull the processed image out; this forces allocation sized from the
      // parsed headers and is where geometry/bounds assumptions surface.
      int errc = 0;
      libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
      if (img) {
        // Oracle: the reported byte-size must match the geometry fields.
        if (img->type == LIBRAW_IMAGE_BITMAP) {
          unsigned long long expected =
              (unsigned long long)img->width * img->height *
              img->colors * ((img->bits + 7) / 8);
          if ((unsigned long long)img->data_size != expected) {
            fprintf(stderr,
                    "[oracle:imgsize] data_size=%u != w*h*c*bpp=%llu "
                    "(w=%u h=%u c=%u bits=%u mode=%d)\n",
                    img->data_size, expected, img->width, img->height,
                    img->colors, img->bits, kModes[i]);
            std::abort();
          }
        }
        lib_raw.dcraw_clear_mem(img);
      }
    }
  }

  // --- Metamorphic / determinism oracle ---------------------------------
  // The same raw bytes, processed twice with the same mode, must yield the
  // same processed-image dimensions and data size.  A disagreement means the
  // mode-driving region produced non-deterministic geometry (uninitialised
  // state or OOB-dependent behaviour) that no sanitizer would flag.
  {
    unsigned w[2] = {0, 0}, h[2] = {0, 0}, c[2] = {0, 0}, b[2] = {0, 0};
    unsigned ds[2] = {0, 0};
    bool ok[2] = {false, false};

    for (int pass = 0; pass < 2; ++pass) {
      LibRaw lib_raw;
      if (lib_raw.open_buffer(
              const_cast<char *>(reinterpret_cast<const char *>(data)),
              size) != LIBRAW_SUCCESS)
        break;
      if (lib_raw.unpack() != LIBRAW_SUCCESS)
        break;

      lib_raw.output_params_ptr()->user_qual = kModes[mode_sel];
      if (lib_raw.dcraw_process() != LIBRAW_SUCCESS)
        break;

      int errc = 0;
      libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
      if (!img)
        break;
      w[pass] = img->width;
      h[pass] = img->height;
      c[pass] = img->colors;
      b[pass] = img->bits;
      ds[pass] = img->data_size;
      ok[pass] = true;
      lib_raw.dcraw_clear_mem(img);
    }

    if (ok[0] && ok[1]) {
      if (w[0] != w[1] || h[0] != h[1] || c[0] != c[1] || b[0] != b[1] ||
          ds[0] != ds[1]) {
        fprintf(stderr,
                "[oracle:determinism] same input/mode produced differing "
                "geometry: run0(w=%u h=%u c=%u b=%u ds=%u) vs "
                "run1(w=%u h=%u c=%u b=%u ds=%u)\n",
                w[0], h[0], c[0], b[0], ds[0], w[1], h[1], c[1], b[1], ds[1]);
        std::abort();
      }
    }
  }

  return 0;
}