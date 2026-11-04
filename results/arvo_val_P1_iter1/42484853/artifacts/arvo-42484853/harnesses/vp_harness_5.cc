/*  Sibling-bug harness for LibRaw post-unpack processing.
    Keeps the reference harness's bytes->open_buffer mapping (so the PoC stays
    a valid seed) but EXPLORES other public entry points and post-processing
    modes before anchoring on the dcraw_process path, and adds a metamorphic
    oracle on the image-size metadata that convert_to_rgb() trusts.
*/

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// extra standard headers for the oracle machinery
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
  // Same size gate as the reference harness.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // IDENTICAL bytes-to-API mapping: the PoC was shaped for exactly this call.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- EXPLORE BEFORE ANCHOR -------------------------------------------
  // Drive public metadata / query entry points that the reference harness
  // never touches. These parse the already-opened container along code paths
  // that feed the same width/height/colors fields convert_to_rgb() relies on.
  // Doing this first means on a FIXED build the fuzzer gets to explore these;
  // on a vulnerable build the original crash still fires later, unchanged.
  {
    // Thumbnail path: a separate decode pipeline over the same parsed state.
    int tr = lib_raw.unpack_thumb();
    (void)tr;
    // Touch the thumbnail accessor regardless (bounds-trusting like the main
    // image path).
    int terr = 0;
    libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&terr);
    if (thumb) {
      LibRaw::dcraw_clear_mem(thumb);
    }
  }

  // ---- Metamorphic / invariant oracle on image geometry ----------------
  // convert_to_rgb() indexes a buffer sized from the raw dimensions. Any
  // correct parser must keep the "sizes" metadata internally consistent and
  // within the memory it actually allocated. Check these relations BEFORE we
  // run the heavy pipeline so a quiet corruption is caught even if ASan would
  // not fire (e.g. a fix that clamps the index but leaves sizes inconsistent).
  {
    const libraw_image_sizes_t &s = lib_raw.imgdata.sizes;
    const unsigned int W = s.width;
    const unsigned int H = s.height;
    const unsigned int RW = s.raw_width;
    const unsigned int RH = s.raw_height;

    // Only assert when the library claims a non-trivial, decoded image.
    if (W > 0 && H > 0 && RW > 0 && RH > 0) {
      // The output image must fit inside the raw canvas plus declared margins;
      // a visible area larger than the raw buffer is a geometry inconsistency
      // that directly feeds the out-of-bounds index in convert_to_rgb().
      unsigned long long visible = (unsigned long long)W * (unsigned long long)H;
      unsigned long long canvas = (unsigned long long)RW * (unsigned long long)RH;

      if (visible > canvas) {
        fprintf(stderr,
                "[oracle:geom] visible %ux%u exceeds raw canvas %ux%u\n", W, H,
                RW, RH);
        std::abort();
      }

      // Margin offsets must leave the visible window inside the raw canvas.
      unsigned long long right = (unsigned long long)s.left_margin + W;
      unsigned long long bottom = (unsigned long long)s.top_margin + H;
      if (right > RW || bottom > RH) {
        fprintf(stderr,
                "[oracle:margin] window (L%u+%u, T%u+%u) escapes raw %ux%u\n",
                s.left_margin, W, s.top_margin, H, RW, RH);
        std::abort();
      }
    }
  }

  // ---- ANCHOR: the original crashing pipeline --------------------------
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // After unpack, re-check that colors count is sane; convert_to_rgb() uses
  // imgdata.idata.colors to size its per-pixel loop.
  {
    int colors = lib_raw.imgdata.idata.colors;
    if (colors < 1 || colors > 4) {
      fprintf(stderr, "[oracle:colors] implausible colors=%d after unpack\n",
              colors);
      std::abort();
    }
  }

  // Diverge from the reference: exercise each interpolation mode on a FRESH
  // run of the pipeline where feasible, and in a different order, so the stack
  // leading into convert_to_rgb() differs from the already-found path. We keep
  // dcraw_process as the real driver (never re-implement it).
  const int modes[] = {Ahd, Linear, Vng, Ppg, Dcb, Dht, AhdModified};
  for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); ++i) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(modes[i]);

    // Vary a couple of output params that also reshape the buffer geometry,
    // steering convert_to_rgb() through less-travelled branches.
    lib_raw.output_params_ptr()->output_bps = (i & 1) ? 16 : 8;
    lib_raw.output_params_ptr()->half_size = (i & 2) ? 1 : 0;

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      break;
    }

    // Realise the processed image through the mem interface too: another
    // consumer of the same sizes, distinct innermost frame from dcraw_process.
    int merr = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&merr);
    if (img) {
      // Oracle: the materialised buffer must match the advertised dimensions.
      unsigned long long expect =
          (unsigned long long)img->width * img->height * img->colors *
          (img->bits / 8);
      if (expect != 0 && img->data_size != expect) {
        fprintf(stderr,
                "[oracle:membuf] data_size=%u != w*h*c*bytes=%llu\n",
                img->data_size, expect);
        LibRaw::dcraw_clear_mem(img);
        std::abort();
      }
      LibRaw::dcraw_clear_mem(img);
    }
  }

  return 0;
}