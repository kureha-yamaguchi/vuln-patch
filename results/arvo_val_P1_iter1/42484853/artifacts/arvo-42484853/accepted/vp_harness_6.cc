#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// Defensive variant-analysis harness for the global-buffer-overflow rooted
// in LibRaw's post-processing path (observed innermost at convert_to_rgb via
// dcraw_process on a crafted TIFF/raw buffer). The original reference harness
// drove dcraw_process generically. Here we:
//   * drive several additional public entry points on the parsed state
//     BEFORE anchoring on the known crashing call, to gain coverage into
//     under-fuzzed query/transform routines along the same call graph;
//   * add a metamorphic / invariant oracle on the image geometry that any
//     correct implementation must satisfy, catching a fix that merely
//     clamps the symptom without restoring consistent sizing.

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

static void geometry_oracle(LibRaw &lib_raw) {
  // Relations true of ANY correct implementation after a successful unpack:
  // the active image window must fit inside the raw canvas, and the output
  // dimensions derived from them must be non-negative and bounded.
  const libraw_image_sizes_t &s = lib_raw.imgdata.sizes;

  // Guard: only assert when the library claims a usable raster.
  if (s.raw_width == 0 || s.raw_height == 0) return;

  // The visible origin + visible extent must not exceed the raw canvas.
  // These are the exact quantities convert_to_rgb() indexes with, so a
  // violation here is the same root cause that produced the OOB read.
  long right = (long)s.left_margin + (long)s.width;
  long bottom = (long)s.top_margin + (long)s.height;

  if (right > (long)s.raw_width + 1 || bottom > (long)s.raw_height + 1) {
    fprintf(stderr,
            "[oracle:geometry] active window (%u+%u x %u+%u) exceeds raw "
            "canvas (%u x %u)\n",
            (unsigned)s.left_margin, (unsigned)s.width,
            (unsigned)s.top_margin, (unsigned)s.height,
            (unsigned)s.raw_width, (unsigned)s.raw_height);
    std::abort();
  }

  // Output dimensions should be consistent with the visible window.
  if (s.iwidth > s.width + 16 || s.iheight > s.height + 16) {
    fprintf(stderr,
            "[oracle:geometry] output dims (%u x %u) exceed visible dims "
            "(%u x %u)\n",
            (unsigned)s.iwidth, (unsigned)s.iheight,
            (unsigned)s.width, (unsigned)s.height);
    std::abort();
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's size guard and bytes->API mapping so the
  // recorded PoC remains a valid seed.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // EXPLORE BEFORE ANCHOR: touch metadata / query entry points that the
  // reference harness never calls. These parse and expose the same crafted
  // dimension fields that feed the crashing post-processing stage, so they
  // exercise the root-cause region through sibling paths.
  (void)lib_raw.adjust_sizes_info_only();
  geometry_oracle(lib_raw);

  // Sibling entry points that walk the parsed object and may touch the same
  // sizing assumptions.
  (void)lib_raw.COLOR(0, 0);
  (void)lib_raw.get_decoder_info(nullptr);

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Re-check geometry now that unpack has (re)populated sizes. A fix that
  // only hardens convert_to_rgb() but leaves the sizes struct inconsistent
  // will trip this before the anchored call.
  geometry_oracle(lib_raw);

  // Use the raw-image fetch path (distinct from dcraw_process) to exercise
  // a different consumer of the same dimensions.
  int err = 0;
  libraw_processed_image_t *raw_img = lib_raw.dcraw_make_mem_image(&err);
  if (raw_img) {
    lib_raw.dcraw_clear_mem(raw_img);
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb, Dht, AhdModified};

  // ANCHOR: this is the known crashing call. Fixed upstream bug uses
  // sizeof(options) by mistake; we iterate the proper element count but still
  // reach dcraw_process so the PoC reproduces.
  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      break;
    }

    // After each successful process, re-validate geometry: convert_to_rgb
    // just ran, so the sizes used for indexing must still be self-consistent.
    geometry_oracle(lib_raw);

    // Also materialise the processed image to drive the memory-image writer,
    // another consumer of the post-processed buffer.
    int merr = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&merr);
    if (img) {
      lib_raw.dcraw_clear_mem(img);
    }

    lib_raw.free_image();
  }

  return 0;
}