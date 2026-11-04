#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// Explore the same parsed RAW state the reference harness reaches, but drive
// it into thumbnail and memory-image extraction paths plus the half-size and
// document-mode option routes that the generic dcraw_process loop does not
// exercise. The PoC bytes-to-API mapping (open_buffer(data,size)) is preserved
// exactly so the recorded seed still reaches the anchored crash site.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (same gate as reference harness).
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // IDENTICAL byte-to-API mapping as the reference harness: feed the raw
  // (data, size) buffer straight into open_buffer with no prefix/re-encode.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- NEW ROUTE 1: thumbnail decode path -------------------------------
  // Drive the same parsed metadata through unpack_thumb + mem thumb, which
  // the reference harness never touches.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    int tcode = 0;
    libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&tcode);
    if (thumb) {
      lib_raw.dcraw_clear_mem(thumb);
    }
  }

  // ---- NEW ROUTE 2: exercise option paths before processing -------------
  // Flip half_size, document mode, and 16-bit output so dcraw_process takes
  // alternative interpolation/scaling branches versus the reference harness.
  libraw_output_params_t *params = lib_raw.output_params_ptr();
  if (params) {
    // Use fuzzed bytes to vary the option set (keeps PoC seed valid: the PoC
    // still flows through open_buffer/unpack identically regardless).
    unsigned char sel = size > 0 ? data[0] : 0;
    params->half_size = (sel >> 0) & 1;
    params->document_mode = (sel >> 1) & 3;
    params->output_bps = ((sel >> 3) & 1) ? 16 : 8;
    params->four_color_rgb = (sel >> 4) & 1;
    params->use_camera_wb = (sel >> 5) & 1;
    params->user_qual = (int)((size > 1 ? data[1] : 0) % 13);
  }

  // ---- NEW ROUTE 3: memory-image extraction -----------------------------
  result = lib_raw.dcraw_process();
  if (result == LIBRAW_SUCCESS) {
    int mcode = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&mcode);
    if (img) {
      lib_raw.dcraw_clear_mem(img);
    }
  }

  return 0;
}