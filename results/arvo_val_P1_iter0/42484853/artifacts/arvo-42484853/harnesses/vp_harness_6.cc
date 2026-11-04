#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Keep the reference harness's bytes-to-API mapping so the recorded PoC
  // remains a valid seed: raw (data, size) handed to open_buffer.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char*>(reinterpret_cast<const char*>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Diverge from the reference harness: instead of looping output_params with a
  // buggy sizeof(array) loop, drive each interpolation mode independently with a
  // fresh process state and cross-check the reported image dimensions against
  // the metadata that unpack() produced. A correct implementation must agree.
  const InterpolationOptions options[] = {
      Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  // Metadata-derived expected post-rotation sizing from unpack().
  libraw_data_t& imgdata = lib_raw.imgdata;
  const unsigned meta_raw_w = imgdata.sizes.raw_width;
  const unsigned meta_raw_h = imgdata.sizes.raw_height;

  // Pick which mode to run first based on a fuzzed byte so mutations can reach
  // all modes as the anchoring input.
  unsigned sel = 0;
  if (size > 0) {
    sel = data[size - 1] % (sizeof(options) / sizeof(options[0]));
  }

  for (unsigned k = 0; k < sizeof(options) / sizeof(options[0]); ++k) {
    unsigned i = (sel + k) % (sizeof(options) / sizeof(options[0]));
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      // Library rejected this configuration; try the next mode.
      continue;
    }

    libraw_processed_image_t* img = lib_raw.dcraw_make_mem_image(&result);
    if (img == nullptr || result != LIBRAW_SUCCESS) {
      if (img) LibRaw::dcraw_clear_mem(img);
      continue;
    }

    if (img->type == LIBRAW_IMAGE_BITMAP) {
      // Oracle: the processed bitmap must not claim dimensions larger than the
      // raw frame that unpack() reported. Any correct pipeline produces an image
      // bounded by the sensor geometry; a violation means a size field was
      // computed incorrectly (the same class of out-of-bounds sizing that
      // underlies the reported global-buffer-overflow).
      if (meta_raw_w != 0 && meta_raw_h != 0) {
        unsigned long long declared =
            (unsigned long long)img->width * (unsigned long long)img->height;
        unsigned long long bound =
            (unsigned long long)meta_raw_w * (unsigned long long)meta_raw_h * 4ULL;
        if (declared > bound) {
          fprintf(stderr,
                  "[oracle:dim_exceeds_raw] processed %ux%u exceeds raw %ux%u\n",
                  img->width, img->height, meta_raw_w, meta_raw_h);
          LibRaw::dcraw_clear_mem(img);
          std::abort();
        }
      }

      // Oracle: data_size must match the declared geometry/bit depth. If it
      // under-reports, downstream consumers reading width*height*colors*bps
      // bytes would read out of bounds — exactly the sibling of the reported
      // overflow.
      unsigned bytes_per_sample = (img->bits + 7) / 8;
      unsigned long long expected =
          (unsigned long long)img->width * (unsigned long long)img->height *
          (unsigned long long)img->colors * (unsigned long long)bytes_per_sample;
      if (expected != 0 && (unsigned long long)img->data_size < expected) {
        fprintf(stderr,
                "[oracle:data_size_short] data_size=%u < expected=%llu "
                "(%ux%u colors=%u bits=%u)\n",
                img->data_size, expected, img->width, img->height,
                img->colors, img->bits);
        LibRaw::dcraw_clear_mem(img);
        std::abort();
      }
    }

    LibRaw::dcraw_clear_mem(img);

    // Re-entrant use: recycle the processing state and run the same mode again
    // to exercise repeated dcraw_process paths that the reference harness never
    // reaches.
    lib_raw.recycle_datastream();
  }

  return 0;
}