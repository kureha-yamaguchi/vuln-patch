#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

// Explore route: after the reference harness's exact byte-to-API mapping
// (open_buffer(data,size) + unpack()), drive the same parsed metadata
// through LibRaw public entry points that the accepted harnesses do NOT
// call. These touch the same decoded/parsed state produced from the PoC
// but reach it through different code paths (thumbnail/metadata accessors,
// color/profile queries, and the alternate memory image/thumb writers that
// take an int* status argument), opening fresh routes into the region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // --- EXACT reference byte-to-API mapping (keeps PoC valid as seed) ---
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // --- NEW ROUTES around the same parsed state --------------------------

  // Route 1: metadata / sizing accessors that no accepted harness calls.
  // These read fields parsed directly from the PoC-shaped TIFF/RAW headers.
  lib_raw.get_decoder_info(nullptr); // tolerant of null per public API? guard below
  {
    libraw_decoder_info_t dinfo;
    memset(&dinfo, 0, sizeof(dinfo));
    lib_raw.get_decoder_info(&dinfo);
  }

  // Query assorted public accessors that walk parsed structures.
  (void)lib_raw.COLOR(0, 0);
  (void)lib_raw.COLOR(1, 1);
  (void)lib_raw.COLOR(2, 2);
  (void)lib_raw.COLOR(3, 3);

  // Camera/color model queries over parsed header-derived tables.
  (void)lib_raw.get_color_maximum(0);
  (void)lib_raw.cameraList();
  (void)lib_raw.cameraCount();

  // Route 2: force an image buffer from the parsed raw data through
  // raw2image + the alternate mem-image writer (int* status overload),
  // a path the generic dcraw_process-driven harnesses don't take here.
  if (lib_raw.raw2image() == LIBRAW_SUCCESS) {
    int errc = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
    if (img) {
      // Touch the produced buffer so sanitizers see any over-read.
      volatile unsigned long long acc = 0;
      size_t n = (size_t)img->data_size;
      for (size_t i = 0; i < n; i += 64) {
        acc += img->data[i];
      }
      (void)acc;
      lib_raw.dcraw_clear_mem(img);
    }
  }

  // Route 3: thumbnail decode via unpack_thumb then the int* status
  // overload of dcraw_make_mem_thumb — distinct error-propagation path.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    int terr = 0;
    libraw_processed_image_t *th = lib_raw.dcraw_make_mem_thumb(&terr);
    if (th) {
      volatile unsigned long long acc = 0;
      size_t n = (size_t)th->data_size;
      for (size_t i = 0; i < n; i += 64) {
        acc += th->data[i];
      }
      (void)acc;
      lib_raw.dcraw_clear_mem(th);
    }
  }

  // Route 4: anchor the ORIGINAL crash at the very end so that on the
  // fixed build the new routes above are all exercised first, and on the
  // vulnerable build the original stack-buffer-overflow still reproduces
  // via dcraw_process if the new routes didn't already fault.
  lib_raw.output_params_ptr()->user_qual = 0; // Linear
  lib_raw.dcraw_process();

  return 0;
}