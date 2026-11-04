#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

// H4: ColorMap / palette (PhotometricInterpretation=3) branch.
// Keep the reference harness's byte-to-API mapping for the PoC:
// open_buffer(data, size) exactly as the reference does, so the recorded
// TIFF PoC remains a valid seed. Then diverge: drive the parsed state
// through raw2image + dcraw_make_mem_image (entry points no accepted
// harness calls) and tweak palette-relevant output params from fuzz bytes
// so the colormap/palette path is exercised along a route the fix may
// not have hardened.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (match reference guard)
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // Same byte-to-API mapping as the reference harness: raw bytes -> open_buffer.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Carve a few control bytes from the tail of the input to steer the
  // palette / colormap-sensitive output parameters. Give the fuzzer the
  // full range for these; they influence which color/output branches run.
  libraw_output_params_t *p = lib_raw.output_params_ptr();
  if (p != nullptr && size >= 6) {
    const uint8_t *tail = data + (size - 6);
    // output_color selects the colorspace conversion path (involves
    // color matrices / lookup tables derived from the decoded metadata).
    p->output_color = static_cast<int>(tail[0] % 7);      // 0..6
    p->output_bps = (tail[1] & 1) ? 16 : 8;
    p->use_camera_wb = tail[2] & 1;
    p->use_auto_wb = tail[3] & 1;
    p->half_size = tail[4] & 1;
    p->user_qual = static_cast<int>(tail[5] % 13);        // interpolation mode
    p->no_auto_bright = 1;
  }

  // New route #1: raw2image feeds the decoded raw into the imgdata.image
  // buffer; for palette/colormap TIFFs this exercises color-index handling.
  result = lib_raw.raw2image();
  if (result != LIBRAW_SUCCESS) {
    // Still continue to the processing path below where possible is not
    // valid after a failed raw2image; just bail cleanly.
    return 0;
  }

  // Drive the color processing / palette expansion.
  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // New route #2: dcraw_make_mem_image materialises the processed image,
  // walking the colormap/palette-expanded output. No accepted harness
  // calls this; it opens a distinct path into the color-table region.
  int errc = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
  if (img != nullptr) {
    // Touch the produced buffer so the read path is forced; then free only
    // what the library handed us for freeing.
    volatile unsigned long long acc = 0;
    if (img->data != nullptr && img->data_size > 0) {
      size_t n = img->data_size;
      for (size_t i = 0; i < n; i += 997) {
        acc += img->data[i];
      }
    }
    (void)acc;
    LibRaw::dcraw_clear_mem(img);
  }

  return 0;
}