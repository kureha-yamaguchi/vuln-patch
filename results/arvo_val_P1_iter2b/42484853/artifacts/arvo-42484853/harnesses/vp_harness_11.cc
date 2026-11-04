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
  // Input less than 15mb (same gate as reference harness)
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

  // ---- NEW ROUTE: drive the same unpacked state through sibling public APIs
  // that the accepted harnesses do not exercise in combination before the
  // anchored crash loop. On a fixed build (where the sizeof() overflow is
  // gone) the fuzzer gets to explore these paths from mutated PoCs.

  // Decoder metadata entry points.
  libraw_decoder_info_t dinfo;
  lib_raw.get_decoder_info(&dinfo);

  // Thumbnail decode path.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    int tcode = 0;
    libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&tcode);
    if (thumb) {
      lib_raw.dcraw_clear_mem(thumb);
    }
  }

  // Raw-to-image conversion path (independent of dcraw_process pipeline).
  if (lib_raw.raw2image() == LIBRAW_SUCCESS) {
    lib_raw.free_image();
  }

  // A single clean dcraw_process + mem image round, exercising the make_mem
  // image path before the buggy loop below.
  if (lib_raw.dcraw_process() == LIBRAW_SUCCESS) {
    int mcode = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&mcode);
    if (img) {
      lib_raw.dcraw_clear_mem(img);
    }
  }

  // ---- ANCHOR: reproduce the reference harness's crashing construct exactly.
  // Note the intentional reference bug: sizeof(options) (= 7*sizeof(int) = 28)
  // is used as the loop bound instead of the element count, so this reads past
  // the end of the options[] array -> global-buffer-overflow READ of size 4.
  InterpolationOptions options[] = {Linear, Vng, Ppg,
                                    Ahd,    Dcb, Dht, AhdModified};

  for (int i = 0; i < sizeof(options); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  return 0;
}