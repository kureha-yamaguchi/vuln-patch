#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// Explore the same parsed RAW state through a different set of public
// entry points than the reference harness: thumbnail extraction and
// memory-image generation under varied output parameters, plus the
// raw2image / subtract_black path. This opens new routes into the
// post-unpack processing region while keeping the reference harness's
// byte-to-API mapping (data,size) -> open_buffer intact so the recorded
// PoC still reaches the anchored dcraw_process crash site.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Use one byte of the (already-consumed-for-open) payload to steer option
  // selection without changing how the PoC bytes feed open_buffer/unpack.
  unsigned char sel = (size > 0) ? data[size - 1] : 0;

  // ---- Route A: thumbnail path (sibling entry points) ----
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    int tcode = 0;
    libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&tcode);
    if (thumb) {
      lib_raw.dcraw_clear_mem(thumb);
    }
  }

  // ---- Route B: raw2image / subtract_black path ----
  libraw_output_params_t *params = lib_raw.output_params_ptr();
  if (params) {
    params->half_size = sel & 1;
    params->four_color_rgb = (sel >> 1) & 1;
    params->use_camera_wb = (sel >> 2) & 1;
    params->no_auto_bright = (sel >> 3) & 1;
    params->output_bps = (sel & 0x10) ? 16 : 8;
  }

  if (lib_raw.raw2image() == LIBRAW_SUCCESS) {
    lib_raw.subtract_black();
    lib_raw.free_image();
  }

  // ---- Route C: anchored crash site ----
  // Drive dcraw_process under a user_qual selection, then produce a memory
  // image. This keeps the known crash reachable with the PoC bytes.
  if (params) {
    params->user_qual = sel % 13;  // covers Linear..AhdModified range
  }

  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  int mcode = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&mcode);
  if (img) {
    lib_raw.dcraw_clear_mem(img);
  }

  return 0;
}