#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <string>
#include <libraw.h>

// H4: strip offset/count array reader (StripOffsets/StripByteCounts).
// Route: feed the PoC bytes to open_buffer EXACTLY as the reference harness
// does (no re-encode, no prefix), then drive the same parsed state deeper
// through public API calls the accepted harnesses do NOT make:
//   raw2image(), dcraw_make_mem_image(), dcraw_make_mem_thumb()
// These build the output image from the strip-organized raw data and exercise
// the StripOffsets/StripByteCounts array reads that trust the tag count.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Match the reference harness's size gate so the PoC is a valid seed.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // IDENTICAL byte-to-API mapping to the reference harness: the recorded
  // PoC is a TIFF container, passed straight through as the buffer.
  int result = lib_raw.open_buffer(
      const_cast<char*>(reinterpret_cast<const char*>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // unpack() reads the strip/tile offset & byte-count arrays indexed by the
  // file-controlled tag counts -- the root-cause site for H4.
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // NEW ROUTE 1: raw2image() -- builds the imgdata.image buffer from the
  // unpacked raw strips. Not called by any accepted harness.
  result = lib_raw.raw2image();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Run a single, well-defined interpolation pass (avoid the reference
  // harness's broken sizeof(options) loop that over-indexes its own array).
  lib_raw.output_params_ptr()->user_qual = 0; // Linear
  lib_raw.output_params_ptr()->use_camera_wb = 1;
  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // NEW ROUTE 2: dcraw_make_mem_image() -- assembles the processed RGB image
  // from the per-strip decoded data. A public entry point no accepted harness
  // drives; owns and frees its own buffer, so we clear it ourselves.
  int errcode = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errcode);
  if (img) {
    // Touch the returned data so the array-sized reads are observed.
    volatile unsigned long acc = 0;
    for (unsigned int i = 0; i < img->data_size; ++i) {
      acc += img->data[i];
    }
    (void)acc;
    lib_raw.dcraw_clear_mem(img);
  }

  // NEW ROUTE 3: dcraw_make_mem_thumb() -- separate strip/offset handling for
  // the thumbnail image data arrays.
  int terrcode = 0;
  libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&terrcode);
  if (thumb) {
    volatile unsigned long tacc = 0;
    for (unsigned int i = 0; i < thumb->data_size; ++i) {
      tacc += thumb->data[i];
    }
    (void)tacc;
    lib_raw.dcraw_clear_mem(thumb);
  }

  return 0;
}