#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <libraw.h>

// New route: drive the same parsed TIFF/RAW metadata state through
// sibling public accessors (COLOR, get_decoder_info, version, thumbnail
// writer) that the accepted harness set never calls, before anchoring on
// the known unpack/dcraw_process crash path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000)
    return 0;

  LibRaw lib_raw;

  // --- ANCHOR: same bytes-to-API mapping as the reference harness ---
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS)
    return 0;

  // --- NEW ROUTE: query decoder metadata before touching pixels. ---
  // get_decoder_info walks the parsed metadata selecting an unpack
  // function; a sibling public entry point not used by the accepted set.
  libraw_decoder_info_t decoder_info;
  memset(&decoder_info, 0, sizeof(decoder_info));
  lib_raw.get_decoder_info(&decoder_info);

  // Static informational accessors that read parsed header fields.
  (void)lib_raw.version();
  (void)lib_raw.versionNumber();

  // Now unpack the primary image (shared anchor with reference harness).
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    // Even if primary unpack failed, attempt the thumbnail path so the
    // fuzzer can explore thumbnail parsing on the fixed build.
    if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
      lib_raw.dcraw_thumb_writer("/dev/null");
    }
    return 0;
  }

  // --- NEW ROUTE: COLOR() reads the CFA pattern tables derived from the
  // parsed header. Exercise it across a window of raw coordinates; on a
  // correct implementation COLOR must always return a small channel index
  // (0..3) for any in-bounds query. Use metamorphic / oracle check. ---
  const int H = lib_raw.imgdata.sizes.iheight;
  const int W = lib_raw.imgdata.sizes.iwidth;
  if (H > 0 && W > 0) {
    // Sample a bounded grid so we don't loop over huge images.
    const int stepR = (H / 64) + 1;
    const int stepC = (W / 64) + 1;
    for (int r = 0; r < H; r += stepR) {
      for (int c = 0; c < W; c += stepC) {
        int ch = lib_raw.COLOR(r, c);
        // Oracle: CFA color channel must be a valid index.
        if (ch < 0 || ch > 3) {
          fprintf(stderr,
                  "[oracle:COLOR-range] COLOR(%d,%d)=%d out of [0,3]\n",
                  r, c, ch);
          std::abort();
        }
      }
    }
  }

  // --- NEW ROUTE: thumbnail extraction/writing on the parsed state. ---
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    lib_raw.dcraw_thumb_writer("/dev/null");
  }

  // --- ANCHOR TAIL: reach the processing region the known crash lives
  // in, now through a state primed by the above accessors. Try a couple
  // of distinct interpolation modes as the reference did. ---
  const int qualities[] = {0 /*Linear*/, 3 /*AHD*/};
  for (size_t i = 0; i < sizeof(qualities) / sizeof(qualities[0]); ++i) {
    lib_raw.output_params_ptr()->user_qual = qualities[i];
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS)
      break;

    int errcode = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errcode);
    if (img) {
      // Oracle: a successfully produced image must have self-consistent
      // dimensions matching its reported data size.
      if (img->type == LIBRAW_IMAGE_BITMAP) {
        unsigned long long expected =
            (unsigned long long)img->width * img->height *
            img->colors * ((img->bits + 7) / 8);
        if (expected != (unsigned long long)img->data_size) {
          fprintf(stderr,
                  "[oracle:image-size] w=%u h=%u c=%u bits=%u "
                  "data_size=%u expected=%llu\n",
                  img->width, img->height, img->colors, img->bits,
                  img->data_size, expected);
          lib_raw.dcraw_clear_mem(img);
          std::abort();
        }
      }
      lib_raw.dcraw_clear_mem(img);
    }
  }

  return 0;
}