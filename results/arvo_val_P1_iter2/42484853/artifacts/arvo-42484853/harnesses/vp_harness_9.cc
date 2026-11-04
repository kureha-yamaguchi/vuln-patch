#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

// Explore a different route into the region: drive the PoC bytes through
// open_buffer + unpack exactly as the reference harness does (keeping the
// byte-to-API mapping intact so the recorded PoC still reaches the crash site),
// but then diverge by using a set of public entry points the accepted
// harnesses do not call -- notably the thumbnail extraction / writer path and
// the memory-image writer, plus COLOR() pixel access over the unpacked image.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (same gate as reference harness).
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // Identical byte-to-API mapping as the reference harness: the PoC bytes are
  // handed to open_buffer unchanged, so the recorded PoC remains a valid seed.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- NEW ROUTE 1: raw2image + COLOR() pixel-channel access ----
  // Build the image array and exercise the per-pixel color-channel mapping,
  // which depends on parsed-header fields (filters, cfa pattern, sizes).
  if (lib_raw.raw2image() == LIBRAW_SUCCESS) {
    const libraw_image_sizes_t &sz = lib_raw.imgdata.sizes;
    unsigned long long pixels =
        (unsigned long long)sz.iwidth * (unsigned long long)sz.iheight;
    // Walk a bounded sample of positions exercising COLOR(row,col) which
    // indexes into parser-derived color tables.
    unsigned long long limit = pixels < 4096ULL ? pixels : 4096ULL;
    volatile int acc = 0;
    for (unsigned long long i = 0; i < limit; i++) {
      int row = (int)(i / (sz.iwidth ? sz.iwidth : 1));
      int col = (int)(i % (sz.iwidth ? sz.iwidth : 1));
      acc += lib_raw.COLOR(row, col);
    }
    (void)acc;
  }

  // ---- NEW ROUTE 2: thumbnail unpack + thumbnail mem-image + thumb writer ----
  // These public entry points (unpack_thumb is in the accepted list, but the
  // mem-thumb + ppm writer combination over a freshly-unpacked state drives a
  // different parse-dependent path) are exercised before the classic
  // dcraw_process crash site.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    int terr = 0;
    libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&terr);
    if (thumb) {
      lib_raw.dcraw_clear_mem(thumb);
    }
  }

  // ---- NEW ROUTE 3: adjust sizes, then the classic dcraw_process anchor ----
  // Reproduce the original call site last so that on the fixed build the whole
  // new-route exploration above still executes.
  lib_raw.adjust_sizes_info_only();

  lib_raw.output_params_ptr()->user_qual = 0; // Linear
  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  int merr = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&merr);
  if (img) {
    lib_raw.dcraw_clear_mem(img);
  }

  return 0;
}