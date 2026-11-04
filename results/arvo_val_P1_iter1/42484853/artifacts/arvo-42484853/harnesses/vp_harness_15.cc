/*  Sibling-bug harness for the LibRaw dcraw_process / convert_to_rgb region.
    Same bytes-to-API mapping as the reference harness (open_buffer(data,size)),
    but it explores additional public entry points and metadata/transform
    call paths BEFORE anchoring on the known crash site, and adds an oracle
    that no sanitizer performs.
*/

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// Keep the include block above VERBATIM and FIRST.

#include <cstdio>
#include <cstdlib>
#include <cstring>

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
  // Input less than 15mb (match reference guard)
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // --- Same bytes-to-API mapping as the reference harness ---
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ============================================================
  // EXPLORE BEFORE ANCHOR: drive the parsed metadata through
  // public queries and sibling entry points the reference
  // harness never touches. On the vulnerable build these run
  // before the known crash; on the fixed build the fuzzer gets
  // to explore deeper from here.
  // ============================================================

  // Probe image metadata accessors on the parsed object. These walk
  // the same header-derived sizes that later overflow in the
  // demosaic / convert_to_rgb path.
  const libraw_data_t &imgdata = lib_raw.imgdata;
  const ushort raw_w = imgdata.sizes.raw_width;
  const ushort raw_h = imgdata.sizes.raw_height;
  const ushort out_w = imgdata.sizes.width;
  const ushort out_h = imgdata.sizes.height;
  const ushort top = imgdata.sizes.top_margin;
  const ushort left = imgdata.sizes.left_margin;
  const unsigned colors = imgdata.idata.colors;
  const unsigned filters = imgdata.idata.filters;

  // ORACLE: any correct parser must keep the visible/output window
  // inside the raw sensor area. If the metadata claims an output
  // region that spills past the raw dimensions, every later
  // index-arithmetic based on these fields (the exact root cause of
  // the convert_to_rgb / demosaic global-buffer-overflow) is
  // operating on inconsistent sizes. No sanitizer checks this
  // relation; it is true of any correct implementation.
  if (raw_w != 0 && raw_h != 0) {
    unsigned need_w = (unsigned)left + (unsigned)out_w;
    unsigned need_h = (unsigned)top + (unsigned)out_h;
    if (need_w > (unsigned)raw_w + 64u || need_h > (unsigned)raw_h + 64u) {
      // Allow a small slack (some formats legitimately pad a few px);
      // a gross violation is a genuine metadata inconsistency.
      fprintf(stderr,
              "[oracle:window-exceeds-raw] out(%u+%u x %u+%u) vs raw(%u x %u)\n",
              (unsigned)left, (unsigned)out_w, (unsigned)top, (unsigned)out_h,
              (unsigned)raw_w, (unsigned)raw_h);
      std::abort();
    }
  }

  // ORACLE: colors must be a sane channel count. convert_to_rgb and
  // the colormatrix code index arrays of fixed size by `colors`.
  // A correct parser never yields colors outside [1,4].
  if (colors != 0 && colors > 4) {
    fprintf(stderr, "[oracle:bad-colors] idata.colors=%u\n", colors);
    std::abort();
  }

  // Exercise sibling public entry points that parse/query the same
  // header state. These are not called by the reference harness.
  (void)lib_raw.COLOR(0, 0);
  if (filters) {
    (void)lib_raw.COLOR(raw_h ? raw_h - 1 : 0, raw_w ? raw_w - 1 : 0);
  }
  (void)lib_raw.get_internal_data_pointer();
  (void)lib_raw.unpack_function_name();
  (void)lib_raw.capabilities();
  lib_raw.get_decoder_info(nullptr); // tolerate null handling path

  // ============================================================
  // ANCHOR: now drive unpack + the demosaic/process path, which is
  // where the recorded PoC crashes. Vary the interpolation mode via
  // the fuzzed input instead of iterating a fixed list, so mutation
  // reaches different code paths.
  // ============================================================

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Re-check the window oracle after unpack, since unpack may adjust
  // sizes based on tile/strip data in the body (a different code
  // path into the same inconsistency).
  {
    const ushort u_raw_w = imgdata.sizes.raw_width;
    const ushort u_raw_h = imgdata.sizes.raw_height;
    const ushort u_out_w = imgdata.sizes.width;
    const ushort u_out_h = imgdata.sizes.height;
    const ushort u_top = imgdata.sizes.top_margin;
    const ushort u_left = imgdata.sizes.left_margin;
    if (u_raw_w != 0 && u_raw_h != 0) {
      unsigned need_w = (unsigned)u_left + (unsigned)u_out_w;
      unsigned need_h = (unsigned)u_top + (unsigned)u_out_h;
      if (need_w > (unsigned)u_raw_w + 64u ||
          need_h > (unsigned)u_raw_h + 64u) {
        fprintf(stderr,
                "[oracle:window-exceeds-raw-postunpack] "
                "out(%u+%u x %u+%u) vs raw(%u x %u)\n",
                (unsigned)u_left, (unsigned)u_out_w, (unsigned)u_top,
                (unsigned)u_out_h, (unsigned)u_raw_w, (unsigned)u_raw_h);
        std::abort();
      }
    }
  }

  // Pick the interpolation mode from the input tail so mutation can
  // steer which demosaic routine runs (different innermost frames),
  // then still fall back to the full sweep to match reference reach.
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb,    Dht, AhdModified};
  int num_options = (int)(sizeof(options) / sizeof(options[0]));

  int sel = 0;
  if (size > 0) {
    sel = (int)(data[size - 1] % (unsigned)num_options);
  }

  // First run the fuzz-selected mode (new ordering / path).
  lib_raw.output_params_ptr()->user_qual =
      static_cast<int>(options[sel]);
  // Also let a second output byte toggle half-size / four-color modes,
  // which change the convert_to_rgb indexing (same root cause region).
  if (size > 1) {
    lib_raw.output_params_ptr()->half_size = (data[size - 2] & 1);
    lib_raw.output_params_ptr()->four_color_rgb = (data[size - 2] >> 1) & 1;
  }

  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Then sweep the remaining modes (reference-style reach), re-entering
  // the process path repeatedly on the same parsed object.
  for (int i = 0; i < num_options; i++) {
    lib_raw.output_params_ptr()->user_qual =
        static_cast<int>(options[i]);
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  // Exercise the memory-image export sibling path, which reads the
  // processed buffer using the same size fields. If convert_to_rgb
  // succeeded with inconsistent sizes, this is another route that
  // reads out of bounds.
  int errc = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
  if (img) {
    // Minimal self-consistency oracle on the exported buffer size.
    if (img->type == LIBRAW_IMAGE_BITMAP) {
      unsigned long long expect =
          (unsigned long long)img->width * img->height * img->colors *
          (img->bits / 8);
      if (expect != (unsigned long long)img->data_size) {
        fprintf(stderr,
                "[oracle:mem-image-size-mismatch] expect=%llu got=%u "
                "(%ux%u c=%u b=%u)\n",
                expect, img->data_size, img->width, img->height,
                img->colors, img->bits);
        LibRaw::dcraw_clear_mem(img);
        std::abort();
      }
    }
    LibRaw::dcraw_clear_mem(img);
  }

  return 0;
}