#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// Sibling-route harness.
//
// Anchor: keep the reference harness's exact byte-to-API mapping so the
// recorded PoC still reaches the known global-buffer-overflow. The PoC
// crashes the vulnerable build the moment dcraw_process() runs with the
// user_qual sweep, exactly as the reference harness does.
//
// Exploration: before taking that anchored path, drive the SAME parsed
// state through public entry points no accepted harness walks
// (dcraw_ppm_tiff_writer / dcraw_thumb_writer via the mem writers, plus
// open_datastream feeding the same bytes through a different ingestion
// API). On the fixed build, where the known crash is gone, the whole
// harness runs and these new routes get explored.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (same gate as the reference harness).
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // Anchor: identical byte-to-API mapping as the reference harness.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- NEW ROUTE: thumbnail extraction + writer, before the anchored
  // dcraw_process crash path. These call project functions not used by
  // any accepted harness (dcraw_thumb_writer). Drive the real parsed
  // state through them so the fixed build explores them.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    int tcode = 0;
    libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&tcode);
    if (thumb) {
      // Sibling writer entry point (no accepted harness calls it).
      lib_raw.dcraw_thumb_writer("/dev/null");
      lib_raw.dcraw_clear_mem(thumb);
    }
  }

  // ---- NEW ROUTE: full image pipeline + PPM/TIFF writer. dcraw_process
  // here is still needed to build the image; the writer
  // (dcraw_ppm_tiff_writer) is the uncovered entry point.
  if (lib_raw.dcraw_process() == LIBRAW_SUCCESS) {
    // Toggle output_tiff so both PPM and TIFF code paths get exercised
    // across mutations of the input.
    libraw_output_params_t *params = lib_raw.output_params_ptr();
    if (params) {
      params->output_tiff = (size & 1) ? 1 : 0;
    }
    lib_raw.dcraw_ppm_tiff_writer("/dev/null");
  }

  // ---- ANCHOR path: reproduce the reference harness's user_qual sweep
  // exactly, so the recorded PoC still lands on the known crash site.
  int options[] = {0, 1, 2, 3, 4, 11, 12};
  for (int i = 0; i < (int)sizeof(options); i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  return 0;
}