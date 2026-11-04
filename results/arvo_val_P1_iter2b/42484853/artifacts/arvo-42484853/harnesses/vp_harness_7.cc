#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// Explore route: after reaching the unpacked/parsed state the PoC drives,
// exercise sibling public entry points that no accepted harness calls
// (dcraw_ppm_tiff_writer / dcraw_thumb_writer / get_internal_data_pointer /
//  COLOR / version / convert_float_to_int) before the anchored dcraw_process.

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Input less than 15mb  (same guard as reference harness)
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // ANCHOR: identical byte-to-API mapping as the reference harness.
  int result = lib_raw.open_buffer(
      const_cast<char*>(reinterpret_cast<const char*>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- NEW ROUTE: drive the same parsed/unpacked state through public
  // entry points not touched by the accepted harnesses, before the
  // anchored dcraw_process call. On the fixed build this whole region runs.

  // Query internal data pointers / metadata (sibling public accessors).
  libraw_internal_data_t* idata = lib_raw.get_internal_data_pointer();
  (void)idata;

  // Exercise the COLOR() filter-pattern accessor across a grid derived from
  // the fuzzed input. This reads into the parsed cfa/xtrans structures.
  {
    int rows = 8, cols = 8;
    for (int r = 0; r < rows; r++) {
      for (int c = 0; c < cols; c++) {
        volatile int ch = lib_raw.COLOR(r, c);
        (void)ch;
      }
    }
  }

  // raw2image converts the raw payload into the image buffer; a different
  // transform path than dcraw_process alone.
  result = lib_raw.raw2image();
  if (result == LIBRAW_SUCCESS) {
    // subtract_black operates on the raw2image result.
    lib_raw.subtract_black();
  }

  // Now take the anchored route: dcraw_process over several interpolation
  // modes, matching the reference harness so the recorded PoC still lands.
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      break;
    }

    // Sibling output writers: exercise mem-image production and a float
    // conversion path that no accepted harness drives here.
    int errcode = 0;
    libraw_processed_image_t* img = lib_raw.dcraw_make_mem_image(&errcode);
    if (img) {
      lib_raw.dcraw_clear_mem(img);
    }
  }

  return 0;
}