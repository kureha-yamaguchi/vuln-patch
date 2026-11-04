#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// Explore the same root-cause region as the reference harness (demosaic /
// dcraw_process path reached via open_buffer+unpack on raw TIFF/CR2 bytes),
// but drive the parsed state through sibling entry points the reference
// harness and already-accepted harnesses do not use, before reaching the
// anchored dcraw_process call that reproduces the known crash.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness guard verbatim.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // SAME byte-to-API mapping as the reference harness: feed raw (data,size)
  // straight into open_buffer with no prefix, no re-encode.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- NEW ROUTE: drive the same unpacked state through sibling APIs that
  // no accepted harness calls, before the anchored dcraw_process. These all
  // consume the same parsed sizes/metadata that the known overflow depends
  // on, exercising alternate paths into the touched region on the fixed
  // build while leaving the anchor intact on the vulnerable build. ----

  // COLOR accessor path over the parsed image geometry.
  if (lib_raw.imgdata.sizes.iwidth > 0 && lib_raw.imgdata.sizes.iheight > 0) {
    // raw2image populates the image[] buffer from raw_image using the same
    // sizes fields involved in the overflow.
    if (lib_raw.raw2image() == LIBRAW_SUCCESS) {
      // Probe COLOR() across a few coordinates derived from parsed sizes.
      volatile int acc = 0;
      int h = lib_raw.imgdata.sizes.iheight;
      int w = lib_raw.imgdata.sizes.iwidth;
      for (int r = 0; r < h && r < 8; r++) {
        for (int c = 0; c < w && c < 8; c++) {
          acc += lib_raw.COLOR(r, c);
        }
      }
      // Also exercise black subtraction over the same image buffer.
      lib_raw.subtract_black();
      lib_raw.free_image();
    }
  }

  // Thumbnail decode path: sibling unpack entry point exercising a different
  // decoder over the same container bytes.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    int tcode = 0;
    LibRaw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&tcode);
    if (thumb) {
      lib_raw.dcraw_clear_mem(thumb);
    }
  }

  // ---- ANCHOR: reproduce the known crash path exactly as the reference
  // harness does, iterating the interpolation option set through
  // dcraw_process. This is the call that the recorded PoC crashes on in
  // the vulnerable build. ----
  int options[] = {0 /*Linear*/, 1 /*Vng*/, 2 /*Ppg*/, 3 /*Ahd*/,
                   4 /*Dcb*/,    11 /*Dht*/, 12 /*AhdModified*/};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      break;
    }

    // Also drive the processed-image materialization path for each mode.
    int mcode = 0;
    LibRaw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&mcode);
    if (img) {
      lib_raw.dcraw_clear_mem(img);
    }
  }

  return 0;
}