#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

// H4: strip offset/count array reader path. Feed the PoC bytes to open_buffer
// exactly as the reference harness does so the recorded TIFF PoC remains a valid
// seed, then drive the SAME parsed state into additional public decode entry
// points (raw2image / dcraw_make_mem_image) that walk the strip offset/count
// arrays, so a sibling unchecked-count read in the strip reader surfaces.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's size guard so the byte-to-API mapping matches.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // Exactly the reference mapping: raw bytes straight into open_buffer.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // unpack() reads the strip/tile offset and byte-count arrays sized from the
  // IFD tag counts -- this is where H4's unchecked array indexing lives.
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // NEW ROUTE: drive the unpacked strip-organized image through raw2image,
  // a public entry point not used by the accepted harnesses. This re-walks the
  // decoded strip data buffers sized from the trusted counts.
  int r2i = lib_raw.raw2image();
  if (r2i != LIBRAW_SUCCESS) {
    return 0;
  }

  // Exercise the processing path (single qual value, no out-of-bounds loop like
  // the buggy reference harness, so we don't re-find its own global-overflow).
  lib_raw.output_params_ptr()->user_qual = 0; // Linear
  int proc = lib_raw.dcraw_process();
  if (proc != LIBRAW_SUCCESS) {
    return 0;
  }

  // NEW ROUTE: materialise the processed image -- another public entry point
  // not called by the accepted harnesses, which reads back the strip-derived
  // image buffer.
  int errcode = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errcode);
  if (img) {
    // touch the returned buffer length relation as a light oracle: the declared
    // data_size must not exceed the pixel-derived expectation for the buffer.
    if (img->type == LIBRAW_IMAGE_BITMAP) {
      unsigned expected =
          (unsigned)img->width * img->height * img->colors *
          ((img->bits + 7) / 8);
      if (img->data_size < expected && expected != 0) {
        fprintf(stderr,
                "[oracle:strip_image_size] declared data_size %u < pixel "
                "expectation %u\n",
                img->data_size, expected);
        std::abort();
      }
    }
    LibRaw::dcraw_clear_mem(img);
  }

  return 0;
}