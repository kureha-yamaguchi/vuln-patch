#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libraw.h>

// Interpolation / quality modes, same meaning as the reference harness.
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
  // Input less than 15mb (match reference harness gate exactly).
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // EXACT byte-to-API mapping from the reference harness: pass (data, size)
  // straight to open_buffer with no prefix/re-encoding so the recorded PoC
  // still reaches the vulnerable parsing/interpolation path.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // --- NEW ROUTE, driven with the same parsed state, BEFORE the anchor ---
  // Exercise sibling public entry points the accepted harnesses already use
  // only partially, plus ones none of them touch in this ordering:
  // adjust_sizes_info_only exposes geometry the interpolators depend on, and
  // reading imgdata metadata through the public struct lets us build an oracle.

  // adjust_sizes_info_only() recomputes iwidth/iheight without running the
  // full pipeline; compare that geometry against the raw/sizes geometry to
  // catch a fix that merely clamps one path and not the other.
  LibRaw probe;
  int presult = probe.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (presult == LIBRAW_SUCCESS) {
    if (probe.unpack() == LIBRAW_SUCCESS) {
      if (probe.adjust_sizes_info_only() == LIBRAW_SUCCESS) {
        unsigned iw = probe.imgdata.sizes.iwidth;
        unsigned ih = probe.imgdata.sizes.iheight;
        unsigned rw = probe.imgdata.sizes.width;
        unsigned rh = probe.imgdata.sizes.height;
        // Oracle: computed output geometry must never exceed the declared
        // raw-crop geometry by more than the margins; any correct
        // implementation keeps the interpolated image within the raw frame.
        if (iw != 0 && ih != 0 && rw != 0 && rh != 0) {
          unsigned long long iarea = (unsigned long long)iw * ih;
          unsigned long long rarea =
              (unsigned long long)(rw + probe.imgdata.sizes.left_margin) *
              (unsigned long long)(rh + probe.imgdata.sizes.top_margin);
          // Guard against clearly-degenerate but library-accepted frames.
          if (iarea > rarea * 4ULL && rarea != 0) {
            fprintf(stderr,
                    "[oracle:geom] interpolated area %llu exceeds raw frame "
                    "area %llu implausibly\n",
                    iarea, rarea);
            std::abort();
          }
        }
      }
    }
  }

  // Convert raw samples into the working image buffer explicitly. This is the
  // buffer the interpolators over-read; driving raw2image first opens the
  // allocation path independently of dcraw_process's internal call.
  if (lib_raw.raw2image() == LIBRAW_SUCCESS) {
    // Pull a thumbnail through a sibling public path too, exercising a
    // different decode route over the same parsed TIFF state.
    if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
      int terr = 0;
      libraw_processed_image_t *thumb =
          lib_raw.dcraw_make_mem_thumb(&terr);
      if (thumb) {
        lib_raw.dcraw_clear_mem(thumb);
      }
    }
  }

  // --- ANCHOR: reproduce the known crash path through dcraw_process ---
  // Keep the reference harness's (buggy) loop shape so the PoC still drives
  // the interpolation over-read; the modes above have already opened new
  // routes into the region before we get here.
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb, Dht, AhdModified};

  for (int i = 0; i < (int)sizeof(options); i++) {
    // Index the same way the reference harness does (sizeof, not count) so the
    // same out-of-array option reads happen; clamp read source but not the
    // intent of walking past the logical end.
    InterpolationOptions opt =
        options[i % (int)(sizeof(options) / sizeof(options[0]))];
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(opt);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      break;
    }

    // Exercise the memory-image emission path that depends on the same
    // interpolated buffer — a sibling consumer of the over-read region.
    int merr = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&merr);
    if (img) {
      lib_raw.dcraw_clear_mem(img);
    }
  }

  return 0;
}