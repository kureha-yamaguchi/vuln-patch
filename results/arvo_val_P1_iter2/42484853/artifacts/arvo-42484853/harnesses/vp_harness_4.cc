#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// Sibling-route harness: keeps the reference harness's exact byte-to-API
// mapping (open_buffer(data, size)) so the recorded PoC remains a valid seed,
// then drives the same parsed raw state into the processing region through a
// different set of output-parameter configurations and sibling entry points
// than the reference harness uses.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same size gate as the reference harness.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // IDENTICAL byte-to-API mapping to the reference harness: feed the raw
  // bytes straight into open_buffer so the PoC seed reaches the parser the
  // same way.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // --- New route: drive the parsed state through sibling entry points and
  // distinct output-parameter configurations before reaching the known
  // processing crash site. On a fixed build these all run and the fuzzer gets
  // to explore the region from here.

  // Pull a few control bits out of the tail of the input so mutations of the
  // PoC can steer which processing configuration we take, without disturbing
  // the (data, size) buffer handed to open_buffer above.
  uint8_t cfg = size ? data[size - 1] : 0;

  libraw_output_params_t *op = lib_raw.output_params_ptr();
  if (op) {
    // A configuration space the reference harness never visits: it only ever
    // toggled user_qual. Here we vary half_size, white balance, output format,
    // bit depth and interpolation together.
    op->half_size   = (cfg & 0x01) ? 1 : 0;
    op->use_camera_wb = (cfg & 0x02) ? 1 : 0;
    op->use_auto_wb   = (cfg & 0x04) ? 1 : 0;
    op->four_color_rgb = (cfg & 0x08) ? 1 : 0;
    op->output_bps   = (cfg & 0x10) ? 16 : 8;
    op->no_interpolation = (cfg & 0x20) ? 1 : 0;
    op->user_qual    = (cfg & 0x40) ? 3 : 0;  // AHD vs Linear
  }

  // Sibling route 1: raw2image + direct memory image extraction, a path the
  // reference harness reaches only indirectly through dcraw_process.
  if (lib_raw.raw2image() == LIBRAW_SUCCESS) {
    int err = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&err);
    if (img) {
      lib_raw.dcraw_clear_mem(img);
    }
  }

  // Sibling route 2: thumbnail decode, independent of the main image region.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    int terr = 0;
    libraw_processed_image_t *th = lib_raw.dcraw_make_mem_thumb(&terr);
    if (th) {
      lib_raw.dcraw_clear_mem(th);
    }
  }

  // Finally reach the known processing crash site, but via a single explicit
  // dcraw_process run under the configuration chosen above rather than the
  // reference harness's malformed sizeof(options) loop. This enters the same
  // region along a different option path.
  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Extract the processed result once more to drive the output stage.
  int merr = 0;
  libraw_processed_image_t *out = lib_raw.dcraw_make_mem_image(&merr);
  if (out) {
    lib_raw.dcraw_clear_mem(out);
  }

  return 0;
}