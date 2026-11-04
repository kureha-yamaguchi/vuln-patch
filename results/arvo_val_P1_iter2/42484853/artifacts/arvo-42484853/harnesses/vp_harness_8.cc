#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep reference harness's input size gate.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // Same byte-to-API mapping as the reference harness: feed raw bytes to
  // open_buffer with no prefix / re-encoding.  This is what keeps the recorded
  // PoC valid as a seed.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // NEW ROUTE: drive the unpacked state through raw2image_ex() + free_image(),
  // and exercise the color/channel accessors and thumbnail path -- entry
  // points not used by the accepted harnesses -- BEFORE reaching the anchored
  // dcraw_process() call so that on a fixed build the fuzzer explores here.

  // raw2image_ex() with subtraction flag: a different conversion entry point.
  int r2i = lib_raw.raw2image_ex(1);
  if (r2i == LIBRAW_SUCCESS) {
    // Walk the color accessor over the raw grid using the parsed dimensions.
    unsigned raw_h = lib_raw.imgdata.sizes.raw_height;
    unsigned raw_w = lib_raw.imgdata.sizes.raw_width;
    unsigned step_h = raw_h ? (raw_h / 8 + 1) : 1;
    unsigned step_w = raw_w ? (raw_w / 8 + 1) : 1;
    for (unsigned row = 0; row < raw_h; row += step_h) {
      for (unsigned col = 0; col < raw_w; col += step_w) {
        // COLOR() indexes the filter pattern; a sibling accessor path.
        volatile int c = lib_raw.COLOR(static_cast<int>(row),
                                       static_cast<int>(col));
        (void)c;
      }
    }
    // Release the image buffer allocated by raw2image_ex.
    lib_raw.free_image();
  }

  // Thumbnail route: another public entry pair distinct from the main image.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    int terr = 0;
    libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&terr);
    if (thumb) {
      LibRaw::dcraw_clear_mem(thumb);
    }
  }

  // Re-derive the image from raw for the dcraw processing path (the anchored
  // call that reproduces the known crash on the vulnerable build).
  if (lib_raw.raw2image() != LIBRAW_SUCCESS) {
    return 0;
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  for (unsigned i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }

    // Produce the processed memory image via the make_mem path too.
    int err = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&err);
    if (img) {
      LibRaw::dcraw_clear_mem(img);
    }
  }

  return 0;
}