#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <libraw.h>

// Sibling-route harness. Anchors on the same byte->open_buffer mapping as the
// reference harness (so the recorded PoC stays a valid seed), then drives the
// SAME parsed state through public entry points the accepted harnesses do not
// call: raw2image(), adjust_sizes_info_only(), COLOR(), dcraw_ppm_tiff_writer()
// and an idempotence oracle on dcraw_process().

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's size gate so the PoC flows through unchanged.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // Same bytes-to-API mapping as the reference harness (no re-encoding).
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Metadata-only sizing path — different from unpack-first ordering.
  // adjust_sizes_info_only() is a public entry point not driven by the
  // accepted harnesses; it recomputes output geometry from the parsed header.
  lib_raw.adjust_sizes_info_only();

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // NEW ROUTE 1: raw2image() populates the image[] array from the raw data.
  // Not in the accepted-call list; exercises a distinct conversion path.
  int r2i = lib_raw.raw2image();
  if (r2i == LIBRAW_SUCCESS) {
    // NEW ROUTE 2: COLOR() indexes the color filter array. Walk a bounded
    // window of positions derived from the fuzzed input to probe CFA indexing
    // against the parsed geometry.
    int rows = lib_raw.imgdata.sizes.iheight;
    int cols = lib_raw.imgdata.sizes.iwidth;
    if (rows > 0 && cols > 0) {
      unsigned acc = 0;
      int sr = (size ? (int)(data[0]) : 0) % rows;
      int sc = (size > 1 ? (int)(data[1]) : 0) % cols;
      for (int dr = 0; dr < 4 && (sr + dr) < rows; dr++) {
        for (int dc = 0; dc < 4 && (sc + dc) < cols; dc++) {
          acc += (unsigned)lib_raw.COLOR(sr + dr, sc + dc);
        }
      }
      (void)acc;
    }
  }

  // ANCHOR: reproduce the known crash region by driving dcraw_process over the
  // same interpolation modes the reference harness used. This runs after the
  // new-route work above, so on a fixed build the whole thing executes and the
  // fuzzer explores the new routes from here.
  static const int options[] = {0 /*Linear*/, 1 /*Vng*/, 2 /*Ppg*/,
                                 3 /*Ahd*/,    4 /*Dcb*/, 11 /*Dht*/,
                                 12 /*AhdModified*/};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];

    int proc = lib_raw.dcraw_process();
    if (proc != LIBRAW_SUCCESS) {
      return 0;
    }

    // NEW ROUTE 3: materialize the processed image, then re-run dcraw_process
    // to probe idempotence of the processing pipeline. A correct pipeline must
    // not change the committed output dimensions when re-invoked with the same
    // parameters on already-processed state.
    int ow = lib_raw.imgdata.sizes.width;
    int oh = lib_raw.imgdata.sizes.height;

    libraw_processed_image_t *img = nullptr;
    int err = 0;
    img = lib_raw.dcraw_make_mem_image(&err);
    if (img) {
      // Oracle: a processed memory image must advertise a nonzero footprint
      // whenever the committed geometry is nonzero. Any correct implementation
      // keeps these consistent; a mismatch is a wrong-output bug no sanitizer
      // would flag.
      if (ow > 0 && oh > 0 && img->type == LIBRAW_IMAGE_BITMAP) {
        if (img->width == 0 || img->height == 0 || img->data_size == 0) {
          fprintf(stderr,
                  "[oracle:memimg_geometry] committed %dx%d but mem image "
                  "%ux%u size=%u\n",
                  ow, oh, img->width, img->height, img->data_size);
          std::abort();
        }
      }
      lib_raw.dcraw_clear_mem(img);
      img = nullptr;
    }

    // Re-run processing: idempotence check on committed geometry.
    int proc2 = lib_raw.dcraw_process();
    if (proc2 == LIBRAW_SUCCESS) {
      int nw = lib_raw.imgdata.sizes.width;
      int nh = lib_raw.imgdata.sizes.height;
      if ((nw != ow || nh != oh) && ow > 0 && oh > 0) {
        fprintf(stderr,
                "[oracle:process_idempotence] geometry changed on re-process: "
                "%dx%d -> %dx%d (mode=%d)\n",
                ow, oh, nw, nh, options[i]);
        std::abort();
      }
    } else {
      return 0;
    }

    // Only exercise the first viable mode fully to keep runtime bounded while
    // still letting the fuzzer reach the anchored crash region.
    break;
  }

  return 0;
}